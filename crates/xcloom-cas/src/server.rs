use crate::proto::*;
use crate::store::{CasMetrics, HybridCasStore, ReadPayload};
use anyhow::{bail, Context, Result};
use std::convert::Infallible;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::body::Body;
use tonic::server::{Grpc, NamedService, UnaryService};
use tonic::{Request, Response, Status};
use tonic_prost::ProstCodec;
use tower::Service;

#[derive(Clone)]
struct CasGrpcRouter {
    store: Arc<HybridCasStore>,
}

impl NamedService for CasGrpcRouter {
    const NAME: &'static str = "compilation_cache_service.cas.v1.CASDBService";
}

#[derive(Clone)]
struct KvGrpcRouter {
    store: Arc<HybridCasStore>,
}

impl NamedService for KvGrpcRouter {
    const NAME: &'static str = "compilation_cache_service.keyvalue.v1.KeyValueDB";
}

fn extract_cas_bytes_source(blob: Option<CasBytes>) -> Result<Result<Vec<u8>, PathBuf>, String> {
    let Some(b) = blob else {
        return Err("missing CASBytes".to_string());
    };
    match b.contents {
        Some(cas_bytes::Contents::Data(d)) => Ok(Ok(d)),
        Some(cas_bytes::Contents::FilePath(p)) => Ok(Err(PathBuf::from(p))),
        None => Ok(Ok(Vec::new())),
    }
}

fn into_cas_bytes(payload: ReadPayload) -> CasBytes {
    let contents = match payload {
        ReadPayload::Inline(d) => cas_bytes::Contents::Data(d),
        ReadPayload::DiskPath(p) => cas_bytes::Contents::FilePath(p.to_string_lossy().into_owned()),
    };
    CasBytes {
        contents: Some(contents),
    }
}

impl Service<http::Request<Body>> for CasGrpcRouter {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let store = self.store.clone();
        let path = req.uri().path().to_string();
        Box::pin(async move {
            match path.as_str() {
                "/compilation_cache_service.cas.v1.CASDBService/Get" => {
                    struct Svc(Arc<HybridCasStore>);
                    impl UnaryService<CasGetRequest> for Svc {
                        type Response = CasGetResponse;
                        type Future = Pin<
                            Box<
                                dyn Future<Output = Result<Response<Self::Response>, Status>>
                                    + Send,
                            >,
                        >;
                        fn call(&mut self, request: Request<CasGetRequest>) -> Self::Future {
                            let st = self.0.clone();
                            Box::pin(async move {
                                let r = request.into_inner();
                                let Some(cid) = r.cas_id else {
                                    return Ok(Response::new(CasGetResponse {
                                        outcome: CasOutcome::Error as i32,
                                        contents: Some(cas_get_response::Contents::Error(
                                            ResponseError {
                                                description: "missing cas_id".into(),
                                            },
                                        )),
                                    }));
                                };
                                match st.get_cas(&cid.id, r.write_to_disk).await {
                                    Ok(Some((payload, refs))) => {
                                        Ok(Response::new(CasGetResponse {
                                            outcome: CasOutcome::Success as i32,
                                            contents: Some(cas_get_response::Contents::Data(
                                                CasObject {
                                                    blob: Some(into_cas_bytes(payload)),
                                                    references: refs
                                                        .into_iter()
                                                        .map(|id| CasDataId { id })
                                                        .collect(),
                                                },
                                            )),
                                        }))
                                    }
                                    Ok(None) => Ok(Response::new(CasGetResponse {
                                        outcome: CasOutcome::ObjectNotFound as i32,
                                        contents: None,
                                    })),
                                    Err(e) => Ok(Response::new(CasGetResponse {
                                        outcome: CasOutcome::Error as i32,
                                        contents: Some(cas_get_response::Contents::Error(
                                            ResponseError {
                                                description: e.to_string(),
                                            },
                                        )),
                                    })),
                                }
                            })
                        }
                    }
                    let mut grpc = Grpc::new(ProstCodec::default())
                        .max_decoding_message_size(512 * 1024 * 1024);
                    Ok(grpc.unary(Svc(store), req).await)
                }
                "/compilation_cache_service.cas.v1.CASDBService/Put" => {
                    struct Svc(Arc<HybridCasStore>);
                    impl UnaryService<CasPutRequest> for Svc {
                        type Response = CasPutResponse;
                        type Future = Pin<
                            Box<
                                dyn Future<Output = Result<Response<Self::Response>, Status>>
                                    + Send,
                            >,
                        >;
                        fn call(&mut self, request: Request<CasPutRequest>) -> Self::Future {
                            let st = self.0.clone();
                            Box::pin(async move {
                                let r = request.into_inner();
                                let Some(obj) = r.data else {
                                    return Ok(Response::new(CasPutResponse {
                                        contents: Some(cas_put_response::Contents::Error(
                                            ResponseError {
                                                description: "missing data".into(),
                                            },
                                        )),
                                    }));
                                };
                                let src = match extract_cas_bytes_source(obj.blob) {
                                    Ok(s) => s,
                                    Err(msg) => {
                                        return Ok(Response::new(CasPutResponse {
                                            contents: Some(cas_put_response::Contents::Error(
                                                ResponseError { description: msg },
                                            )),
                                        }))
                                    }
                                };
                                let refs = obj.references.into_iter().map(|x| x.id).collect();
                                match st.put_cas(src, refs).await {
                                    Ok(id) => Ok(Response::new(CasPutResponse {
                                        contents: Some(cas_put_response::Contents::CasId(
                                            CasDataId { id },
                                        )),
                                    })),
                                    Err(e) => Ok(Response::new(CasPutResponse {
                                        contents: Some(cas_put_response::Contents::Error(
                                            ResponseError {
                                                description: e.to_string(),
                                            },
                                        )),
                                    })),
                                }
                            })
                        }
                    }
                    let mut grpc = Grpc::new(ProstCodec::default())
                        .max_decoding_message_size(512 * 1024 * 1024);
                    Ok(grpc.unary(Svc(store), req).await)
                }
                "/compilation_cache_service.cas.v1.CASDBService/Load" => {
                    struct Svc(Arc<HybridCasStore>);
                    impl UnaryService<CasLoadRequest> for Svc {
                        type Response = CasLoadResponse;
                        type Future = Pin<
                            Box<
                                dyn Future<Output = Result<Response<Self::Response>, Status>>
                                    + Send,
                            >,
                        >;
                        fn call(&mut self, request: Request<CasLoadRequest>) -> Self::Future {
                            let st = self.0.clone();
                            Box::pin(async move {
                                let r = request.into_inner();
                                let Some(cid) = r.cas_id else {
                                    return Ok(Response::new(CasLoadResponse {
                                        outcome: CasOutcome::Error as i32,
                                        contents: Some(cas_load_response::Contents::Error(
                                            ResponseError {
                                                description: "missing cas_id".into(),
                                            },
                                        )),
                                    }));
                                };
                                match st.get_cas(&cid.id, r.write_to_disk).await {
                                    Ok(Some((payload, _))) => Ok(Response::new(CasLoadResponse {
                                        outcome: CasOutcome::Success as i32,
                                        contents: Some(cas_load_response::Contents::Data(
                                            CasBlob {
                                                blob: Some(into_cas_bytes(payload)),
                                            },
                                        )),
                                    })),
                                    Ok(None) => Ok(Response::new(CasLoadResponse {
                                        outcome: CasOutcome::ObjectNotFound as i32,
                                        contents: None,
                                    })),
                                    Err(e) => Ok(Response::new(CasLoadResponse {
                                        outcome: CasOutcome::Error as i32,
                                        contents: Some(cas_load_response::Contents::Error(
                                            ResponseError {
                                                description: e.to_string(),
                                            },
                                        )),
                                    })),
                                }
                            })
                        }
                    }
                    let mut grpc = Grpc::new(ProstCodec::default())
                        .max_decoding_message_size(512 * 1024 * 1024);
                    Ok(grpc.unary(Svc(store), req).await)
                }
                "/compilation_cache_service.cas.v1.CASDBService/Save" => {
                    struct Svc(Arc<HybridCasStore>);
                    impl UnaryService<CasSaveRequest> for Svc {
                        type Response = CasSaveResponse;
                        type Future = Pin<
                            Box<
                                dyn Future<Output = Result<Response<Self::Response>, Status>>
                                    + Send,
                            >,
                        >;
                        fn call(&mut self, request: Request<CasSaveRequest>) -> Self::Future {
                            let st = self.0.clone();
                            Box::pin(async move {
                                let r = request.into_inner();
                                let Some(blob_wrap) = r.data else {
                                    return Ok(Response::new(CasSaveResponse {
                                        contents: Some(cas_save_response::Contents::Error(
                                            ResponseError {
                                                description: "missing data".into(),
                                            },
                                        )),
                                    }));
                                };
                                let src = match extract_cas_bytes_source(blob_wrap.blob) {
                                    Ok(s) => s,
                                    Err(msg) => {
                                        return Ok(Response::new(CasSaveResponse {
                                            contents: Some(cas_save_response::Contents::Error(
                                                ResponseError { description: msg },
                                            )),
                                        }))
                                    }
                                };
                                match st.put_cas(src, Vec::new()).await {
                                    Ok(id) => Ok(Response::new(CasSaveResponse {
                                        contents: Some(cas_save_response::Contents::CasId(
                                            CasDataId { id },
                                        )),
                                    })),
                                    Err(e) => Ok(Response::new(CasSaveResponse {
                                        contents: Some(cas_save_response::Contents::Error(
                                            ResponseError {
                                                description: e.to_string(),
                                            },
                                        )),
                                    })),
                                }
                            })
                        }
                    }
                    let mut grpc = Grpc::new(ProstCodec::default())
                        .max_decoding_message_size(512 * 1024 * 1024);
                    Ok(grpc.unary(Svc(store), req).await)
                }
                _ => Ok(unimplemented_grpc()),
            }
        })
    }
}

impl Service<http::Request<Body>> for KvGrpcRouter {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let store = self.store.clone();
        let path = req.uri().path().to_string();
        Box::pin(async move {
            match path.as_str() {
                "/compilation_cache_service.keyvalue.v1.KeyValueDB/GetValue" => {
                    struct Svc(Arc<HybridCasStore>);
                    impl UnaryService<GetValueRequest> for Svc {
                        type Response = GetValueResponse;
                        type Future = Pin<
                            Box<
                                dyn Future<Output = Result<Response<Self::Response>, Status>>
                                    + Send,
                            >,
                        >;
                        fn call(&mut self, request: Request<GetValueRequest>) -> Self::Future {
                            let st = self.0.clone();
                            Box::pin(async move {
                                let r = request.into_inner();
                                match st.get_kv(&r.key).await {
                                    Ok(Some(entries)) => Ok(Response::new(GetValueResponse {
                                        outcome: KvOutcome::Success as i32,
                                        contents: Some(get_value_response::Contents::Value(
                                            KvValue { entries },
                                        )),
                                    })),
                                    Ok(None) => Ok(Response::new(GetValueResponse {
                                        outcome: KvOutcome::KeyNotFound as i32,
                                        contents: None,
                                    })),
                                    Err(e) => Ok(Response::new(GetValueResponse {
                                        outcome: KvOutcome::Error as i32,
                                        contents: Some(get_value_response::Contents::Error(
                                            ResponseError {
                                                description: e.to_string(),
                                            },
                                        )),
                                    })),
                                }
                            })
                        }
                    }
                    let mut grpc = Grpc::new(ProstCodec::default())
                        .max_decoding_message_size(64 * 1024 * 1024);
                    Ok(grpc.unary(Svc(store), req).await)
                }
                "/compilation_cache_service.keyvalue.v1.KeyValueDB/PutValue" => {
                    struct Svc(Arc<HybridCasStore>);
                    impl UnaryService<PutValueRequest> for Svc {
                        type Response = PutValueResponse;
                        type Future = Pin<
                            Box<
                                dyn Future<Output = Result<Response<Self::Response>, Status>>
                                    + Send,
                            >,
                        >;
                        fn call(&mut self, request: Request<PutValueRequest>) -> Self::Future {
                            let st = self.0.clone();
                            Box::pin(async move {
                                let r = request.into_inner();
                                let entries = r.value.map(|v| v.entries).unwrap_or_default();
                                match st.put_kv(&r.key, entries).await {
                                    Ok(()) => Ok(Response::new(PutValueResponse { error: None })),
                                    Err(e) => Ok(Response::new(PutValueResponse {
                                        error: Some(ResponseError {
                                            description: e.to_string(),
                                        }),
                                    })),
                                }
                            })
                        }
                    }
                    let mut grpc = Grpc::new(ProstCodec::default())
                        .max_decoding_message_size(64 * 1024 * 1024);
                    Ok(grpc.unary(Svc(store), req).await)
                }
                _ => Ok(unimplemented_grpc()),
            }
        })
    }
}

fn unimplemented_grpc() -> http::Response<Body> {
    http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .header("grpc-status", "12")
        .body(Body::empty())
        .unwrap()
}

pub struct CasServerHandle {
    pub socket_path: PathBuf,
    pub metrics: Arc<CasMetrics>,
    store: Arc<HybridCasStore>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

/// Compute version-gated Xcode compilation cache build settings for a CAS Unix domain socket:
/// - Xcode 26+ (`xcode_major >= 26`): Apple's official `CASDBService` gRPC socket plugin + detached key queries.
/// - Unknown / CommandLineTools (`xcode_major == 0`) or Xcode < 26 (`1..=25`): empty (`Vec::new()`).
pub fn xcode_build_env_for_socket(socket_path: &Path, xcode_major: u32) -> Vec<(String, String)> {
    if xcode_major < 26 {
        return Vec::new();
    }
    vec![
        (
            "COMPILATION_CACHE_ENABLE_PLUGIN".to_string(),
            "YES".to_string(),
        ),
        (
            "COMPILATION_CACHE_REMOTE_SERVICE_PATH".to_string(),
            socket_path.to_string_lossy().into_owned(),
        ),
        (
            "COMPILATION_CACHE_ENABLE_DETACHED_KEY_QUERIES".to_string(),
            "YES".to_string(),
        ),
    ]
}

impl CasServerHandle {
    pub fn xcode_build_env(&self) -> Vec<(String, String)> {
        self.xcode_build_env_for(27)
    }

    /// Return version-gated Xcode compilation cache build settings:
    /// - Xcode 26+ (`xcode_major >= 26`): Apple's official `CASDBService` gRPC socket plugin + detached key queries
    /// - Unknown / CommandLineTools (`xcode_major == 0`) or Xcode < 26 (`xcode_major < 26`): empty
    pub fn xcode_build_env_for(&self, xcode_major: u32) -> Vec<(String, String)> {
        xcode_build_env_for_socket(&self.socket_path, xcode_major)
    }

    pub async fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
        self.store.flush_uploads().await;
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for CasServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

pub fn start_unix_cas_server(
    socket_path: &Path,
    store: Arc<HybridCasStore>,
) -> Result<CasServerHandle> {
    if socket_path.as_os_str().len() >= 104 {
        bail!(
            "Unix domain socket path exceeds Darwin 104-byte SUN_LEN limit: {}",
            socket_path.display()
        );
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let _ = std::fs::remove_file(socket_path);
    let uds = UnixListener::bind(socket_path)
        .with_context(|| format!("binding CAS Unix socket {}", socket_path.display()))?;
    let stream = UnixListenerStream::new(uds);

    let (tx, rx) = oneshot::channel::<()>();
    let metrics = store.metrics.clone();
    let store_ref = store.clone();
    let cas_svc = CasGrpcRouter {
        store: store.clone(),
    };
    let kv_svc = KvGrpcRouter { store };

    let join = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(cas_svc)
            .add_service(kv_svc)
            .serve_with_incoming_shutdown(stream, async {
                let _ = rx.await;
            })
            .await;
    });

    Ok(CasServerHandle {
        socket_path: socket_path.to_path_buf(),
        metrics,
        store: store_ref,
        shutdown_tx: Some(tx),
        join: Some(join),
    })
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
