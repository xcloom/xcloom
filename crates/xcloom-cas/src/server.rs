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
mod tests {
    use super::*;
    use crate::codec::derive_x8_cas_id;
    use hyper_util::rt::TokioIo;
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;
    use tokio::net::UnixStream;
    use tonic::transport::{Endpoint, Uri};
    use tower::service_fn;

    #[tokio::test]
    async fn unix_socket_cas_and_kv_grpc_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            HybridCasStore::new(tmp.path().join("cas-l1"), tmp.path().join("cas-tmp"), None)
                .unwrap();
        let sock_path = std::env::temp_dir().join(format!(
            "vx-cas-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));

        let mut handle = start_unix_cas_server(&sock_path, store).unwrap();

        let connect_sock = sock_path.clone();
        let channel = Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(service_fn(move |_: Uri| {
                let p = connect_sock.clone();
                async move {
                    let s = UnixStream::connect(p).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(s))
                }
            }))
            .await
            .unwrap();

        let mut grpc = tonic::client::Grpc::new(channel);

        // 1. CASDBService/Put (inline bytes + references)
        let payload = b"compiled swift module payload".to_vec();
        let ref_id = b"child-cas-id-001".to_vec();
        let expected_id = derive_x8_cas_id(&payload, std::slice::from_ref(&ref_id));

        grpc.ready().await.unwrap();
        let put_resp: CasPutResponse = grpc
            .unary(
                Request::new(CasPutRequest {
                    data: Some(CasObject {
                        blob: Some(CasBytes {
                            contents: Some(cas_bytes::Contents::Data(payload.clone())),
                        }),
                        references: vec![CasDataId { id: ref_id.clone() }],
                    }),
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.cas.v1.CASDBService/Put",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();

        let returned_id = match put_resp.contents.unwrap() {
            cas_put_response::Contents::CasId(cid) => cid.id,
            other => panic!("unexpected Put response: {other:?}"),
        };
        assert_eq!(returned_id, expected_id);

        // 2. CASDBService/Get (inline)
        grpc.ready().await.unwrap();
        let get_inline: CasGetResponse = grpc
            .unary(
                Request::new(CasGetRequest {
                    cas_id: Some(CasDataId {
                        id: returned_id.clone(),
                    }),
                    write_to_disk: false,
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.cas.v1.CASDBService/Get",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(get_inline.outcome, CasOutcome::Success as i32);
        let obj = match get_inline.contents.unwrap() {
            cas_get_response::Contents::Data(o) => o,
            other => panic!("unexpected Get inline contents: {other:?}"),
        };
        assert_eq!(obj.references.len(), 1);
        assert_eq!(obj.references[0].id, ref_id);
        match obj.blob.unwrap().contents.unwrap() {
            cas_bytes::Contents::Data(d) => assert_eq!(d, payload),
            other => panic!("expected inline Data, got {other:?}"),
        }

        // 3. CASDBService/Get (write_to_disk = true -> zero-copy FilePath)
        grpc.ready().await.unwrap();
        let get_disk: CasGetResponse = grpc
            .unary(
                Request::new(CasGetRequest {
                    cas_id: Some(CasDataId {
                        id: returned_id.clone(),
                    }),
                    write_to_disk: true,
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.cas.v1.CASDBService/Get",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(get_disk.outcome, CasOutcome::Success as i32);
        let disk_obj = match get_disk.contents.unwrap() {
            cas_get_response::Contents::Data(o) => o,
            other => panic!("unexpected Get disk contents: {other:?}"),
        };
        match disk_obj.blob.unwrap().contents.unwrap() {
            cas_bytes::Contents::FilePath(fp) => {
                assert_eq!(std::fs::read(&fp).unwrap(), payload);
            }
            other => panic!("expected zero-copy FilePath, got {other:?}"),
        }

        // 4. CASDBService/Save (from FilePath) + Load
        let src_file = tmp.path().join("object.o");
        let obj_bytes = b"mach-o object file bytes 1234567890".to_vec();
        std::fs::write(&src_file, &obj_bytes).unwrap();

        grpc.ready().await.unwrap();
        let save_resp: CasSaveResponse = grpc
            .unary(
                Request::new(CasSaveRequest {
                    data: Some(CasBlob {
                        blob: Some(CasBytes {
                            contents: Some(cas_bytes::Contents::FilePath(
                                src_file.to_string_lossy().into_owned(),
                            )),
                        }),
                    }),
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.cas.v1.CASDBService/Save",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        let saved_id = match save_resp.contents.unwrap() {
            cas_save_response::Contents::CasId(cid) => cid.id,
            other => panic!("unexpected Save contents: {other:?}"),
        };

        grpc.ready().await.unwrap();
        let load_resp: CasLoadResponse = grpc
            .unary(
                Request::new(CasLoadRequest {
                    cas_id: Some(CasDataId { id: saved_id }),
                    write_to_disk: false,
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.cas.v1.CASDBService/Load",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(load_resp.outcome, CasOutcome::Success as i32);

        // 5. KeyValueDB/PutValue & GetValue
        let mut entries = HashMap::new();
        entries.insert("Output".to_string(), returned_id.clone());

        grpc.ready().await.unwrap();
        let kv_put: PutValueResponse = grpc
            .unary(
                Request::new(PutValueRequest {
                    key: b"action-key-001".to_vec(),
                    value: Some(KvValue {
                        entries: entries.clone(),
                    }),
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.keyvalue.v1.KeyValueDB/PutValue",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert!(kv_put.error.is_none());

        grpc.ready().await.unwrap();
        let kv_get: GetValueResponse = grpc
            .unary(
                Request::new(GetValueRequest {
                    key: b"action-key-001".to_vec(),
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.keyvalue.v1.KeyValueDB/GetValue",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(kv_get.outcome, KvOutcome::Success as i32);
        match kv_get.contents.unwrap() {
            get_value_response::Contents::Value(v) => assert_eq!(v.entries, entries),
            other => panic!("unexpected GetValue contents: {other:?}"),
        }

        grpc.ready().await.unwrap();
        let kv_miss: GetValueResponse = grpc
            .unary(
                Request::new(GetValueRequest {
                    key: b"missing-action-key".to_vec(),
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.keyvalue.v1.KeyValueDB/GetValue",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(kv_miss.outcome, KvOutcome::KeyNotFound as i32);

        assert_eq!(handle.metrics.cas_hits_l1.load(Ordering::Relaxed), 3);
        assert_eq!(handle.metrics.kv_hits_l1.load(Ordering::Relaxed), 1);
        assert_eq!(handle.metrics.kv_misses.load(Ordering::Relaxed), 1);
        assert_eq!(handle.metrics.cas_puts.load(Ordering::Relaxed), 2);
        assert_eq!(handle.metrics.kv_puts.load(Ordering::Relaxed), 1);

        // Verify Xcode 0 (CLT) / < 26 vs Xcode 26+ version-gated build settings matrix!
        assert!(
            handle.xcode_build_env_for(0).is_empty(),
            "CLT/unknown xcode_major==0 must be empty"
        );
        assert!(handle.xcode_build_env_for(15).is_empty());
        assert!(handle.xcode_build_env_for(16).is_empty());
        assert!(handle.xcode_build_env_for(25).is_empty());
        let env26 = handle.xcode_build_env_for(26);
        assert!(env26
            .iter()
            .any(|(k, v)| k == "COMPILATION_CACHE_ENABLE_PLUGIN" && v == "YES"));
        assert!(env26
            .iter()
            .any(|(k, v)| k == "COMPILATION_CACHE_REMOTE_SERVICE_PATH"
                && v == &sock_path.to_string_lossy()));
        assert!(env26
            .iter()
            .any(|(k, v)| k == "COMPILATION_CACHE_ENABLE_DETACHED_KEY_QUERIES" && v == "YES"));
        let env27 = handle.xcode_build_env_for(27);
        assert_eq!(env26, env27);
        assert_eq!(handle.xcode_build_env(), env27);

        handle.shutdown().await;
    }

    #[test]
    fn xcode_build_env_for_socket_strictly_gates_clt_and_pre_26_xcodes() {
        let sock = Path::new("/tmp/xcl-test.sock");
        for ver in [0u32, 1, 14, 15, 16, 17, 25] {
            assert!(
                xcode_build_env_for_socket(sock, ver).is_empty(),
                "xcode_major={ver} must emit empty CAS plugin env"
            );
        }
        for ver in [26u32, 27, 28, 30] {
            let env = xcode_build_env_for_socket(sock, ver);
            assert_eq!(env.len(), 3);
            assert!(env.contains(&("COMPILATION_CACHE_ENABLE_PLUGIN".into(), "YES".into())));
            assert!(env.contains(&(
                "COMPILATION_CACHE_REMOTE_SERVICE_PATH".into(),
                "/tmp/xcl-test.sock".into()
            )));
            assert!(env.contains(&(
                "COMPILATION_CACHE_ENABLE_DETACHED_KEY_QUERIES".into(),
                "YES".into()
            )));
        }
    }

    #[test]
    fn start_unix_cas_server_rejects_oversized_sun_len_socket_path() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            HybridCasStore::new(tmp.path().join("l1"), tmp.path().join("tmp"), None).unwrap();
        let long_sock = PathBuf::from(format!("/tmp/{}.sock", "x".repeat(110)));
        assert!(long_sock.as_os_str().len() >= 104);
        let res = start_unix_cas_server(&long_sock, store);
        let err = match res {
            Ok(_) => panic!("expected SUN_LEN >= 104 rejection"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("104-byte SUN_LEN"));
    }

    #[tokio::test]
    async fn grpc_cas_and_kv_high_concurrency_put_get_save_load() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            HybridCasStore::new(tmp.path().join("cas-l1"), tmp.path().join("cas-tmp"), None)
                .unwrap();
        let sock_td = tempfile::Builder::new()
            .prefix("vxc-")
            .tempdir_in("/tmp")
            .unwrap();
        let sock_path = sock_td.path().join("c.sock");
        let mut handle = start_unix_cas_server(&sock_path, store).unwrap();

        let connect_sock = sock_path.clone();
        let channel = Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(service_fn(move |_: Uri| {
                let p = connect_sock.clone();
                async move {
                    let s = UnixStream::connect(p).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(s))
                }
            }))
            .await
            .unwrap();

        let mut tasks = Vec::new();
        for idx in 0u32..16 {
            let ch = channel.clone();
            let dir = tmp.path().to_path_buf();
            tasks.push(tokio::spawn(async move {
                let mut grpc = tonic::client::Grpc::new(ch);

                // A. Put + Get (with child reference)
                let body = format!("module-object-{idx}-payload").into_bytes();
                let child = format!("ref-{idx}").into_bytes();
                let expected_cas_id = derive_x8_cas_id(&body, std::slice::from_ref(&child));

                grpc.ready().await.unwrap();
                let put: CasPutResponse = grpc
                    .unary(
                        Request::new(CasPutRequest {
                            data: Some(CasObject {
                                blob: Some(CasBytes {
                                    contents: Some(cas_bytes::Contents::Data(body.clone())),
                                }),
                                references: vec![CasDataId { id: child.clone() }],
                            }),
                        }),
                        http::uri::PathAndQuery::from_static(
                            "/compilation_cache_service.cas.v1.CASDBService/Put",
                        ),
                        ProstCodec::default(),
                    )
                    .await
                    .unwrap()
                    .into_inner();
                let cid = match put.contents.unwrap() {
                    cas_put_response::Contents::CasId(c) => c.id,
                    other => panic!("unexpected Put: {other:?}"),
                };
                assert_eq!(cid, expected_cas_id);

                grpc.ready().await.unwrap();
                let get: CasGetResponse = grpc
                    .unary(
                        Request::new(CasGetRequest {
                            cas_id: Some(CasDataId { id: cid.clone() }),
                            write_to_disk: idx % 2 == 0,
                        }),
                        http::uri::PathAndQuery::from_static(
                            "/compilation_cache_service.cas.v1.CASDBService/Get",
                        ),
                        ProstCodec::default(),
                    )
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(get.outcome, CasOutcome::Success as i32);
                let got_obj = match get.contents.unwrap() {
                    cas_get_response::Contents::Data(o) => o,
                    other => panic!("unexpected Get: {other:?}"),
                };
                assert_eq!(got_obj.references.len(), 1);
                assert_eq!(got_obj.references[0].id, child);
                match got_obj.blob.unwrap().contents.unwrap() {
                    cas_bytes::Contents::Data(d) => assert_eq!(d, body),
                    cas_bytes::Contents::FilePath(fp) => {
                        assert_eq!(std::fs::read(fp).unwrap(), body)
                    }
                }

                // B. Save + Load (raw blob without refs)
                let raw_blob = format!("raw-save-blob-{idx}").into_bytes();
                let src_f = dir.join(format!("save-{idx}.bin"));
                std::fs::write(&src_f, &raw_blob).unwrap();

                grpc.ready().await.unwrap();
                let save: CasSaveResponse = grpc
                    .unary(
                        Request::new(CasSaveRequest {
                            data: Some(CasBlob {
                                blob: Some(CasBytes {
                                    contents: if idx % 2 == 0 {
                                        Some(cas_bytes::Contents::FilePath(
                                            src_f.to_string_lossy().into_owned(),
                                        ))
                                    } else {
                                        Some(cas_bytes::Contents::Data(raw_blob.clone()))
                                    },
                                }),
                            }),
                        }),
                        http::uri::PathAndQuery::from_static(
                            "/compilation_cache_service.cas.v1.CASDBService/Save",
                        ),
                        ProstCodec::default(),
                    )
                    .await
                    .unwrap()
                    .into_inner();
                let sid = match save.contents.unwrap() {
                    cas_save_response::Contents::CasId(c) => c.id,
                    other => panic!("unexpected Save: {other:?}"),
                };

                grpc.ready().await.unwrap();
                let load: CasLoadResponse = grpc
                    .unary(
                        Request::new(CasLoadRequest {
                            cas_id: Some(CasDataId { id: sid.clone() }),
                            write_to_disk: idx % 3 == 0,
                        }),
                        http::uri::PathAndQuery::from_static(
                            "/compilation_cache_service.cas.v1.CASDBService/Load",
                        ),
                        ProstCodec::default(),
                    )
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(load.outcome, CasOutcome::Success as i32);
                match load.contents.unwrap() {
                    cas_load_response::Contents::Data(b) => match b.blob.unwrap().contents.unwrap()
                    {
                        cas_bytes::Contents::Data(d) => assert_eq!(d, raw_blob),
                        cas_bytes::Contents::FilePath(fp) => {
                            assert_eq!(std::fs::read(fp).unwrap(), raw_blob)
                        }
                    },
                    other => panic!("unexpected Load: {other:?}"),
                }

                // C. KeyValueDB PutValue + GetValue
                let mut kv = HashMap::new();
                kv.insert("llvm.cas".into(), cid);
                kv.insert("llvm.save".into(), sid);
                let action_key = format!("act-key-{idx}").into_bytes();

                grpc.ready().await.unwrap();
                let pv: PutValueResponse = grpc
                    .unary(
                        Request::new(PutValueRequest {
                            key: action_key.clone(),
                            value: Some(KvValue {
                                entries: kv.clone(),
                            }),
                        }),
                        http::uri::PathAndQuery::from_static(
                            "/compilation_cache_service.keyvalue.v1.KeyValueDB/PutValue",
                        ),
                        ProstCodec::default(),
                    )
                    .await
                    .unwrap()
                    .into_inner();
                assert!(pv.error.is_none());

                grpc.ready().await.unwrap();
                let gv: GetValueResponse = grpc
                    .unary(
                        Request::new(GetValueRequest { key: action_key }),
                        http::uri::PathAndQuery::from_static(
                            "/compilation_cache_service.keyvalue.v1.KeyValueDB/GetValue",
                        ),
                        ProstCodec::default(),
                    )
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(gv.outcome, KvOutcome::Success as i32);
                match gv.contents.unwrap() {
                    get_value_response::Contents::Value(v) => assert_eq!(v.entries, kv),
                    other => panic!("unexpected GetValue: {other:?}"),
                }
            }));
        }

        for t in tasks {
            t.await.unwrap();
        }

        let snap = handle.metrics.snapshot();
        assert_eq!(snap.cas_puts, 32);
        assert_eq!(snap.cas_hits_l1, 32);
        assert_eq!(snap.kv_puts, 16);
        assert_eq!(snap.kv_hits_l1, 16);
        assert_eq!(snap.action_hits(), 16);
        assert_eq!(snap.action_misses(), 0);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn grpc_handles_missing_fields_not_found_and_unimplemented_rpcs() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            HybridCasStore::new(tmp.path().join("cas-l1"), tmp.path().join("cas-tmp"), None)
                .unwrap();
        let sock_td = tempfile::Builder::new()
            .prefix("vxe-")
            .tempdir_in("/tmp")
            .unwrap();
        let sock_path = sock_td.path().join("c.sock");
        let mut handle = start_unix_cas_server(&sock_path, store).unwrap();

        let connect_sock = sock_path.clone();
        let channel = Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(service_fn(move |_: Uri| {
                let p = connect_sock.clone();
                async move {
                    let s = UnixStream::connect(p).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(s))
                }
            }))
            .await
            .unwrap();
        let mut grpc = tonic::client::Grpc::new(channel);

        // Get missing cas_id field -> CasOutcome::Error
        grpc.ready().await.unwrap();
        let g_missing: CasGetResponse = grpc
            .unary(
                Request::new(CasGetRequest {
                    cas_id: None,
                    write_to_disk: false,
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.cas.v1.CASDBService/Get",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(g_missing.outcome, CasOutcome::Error as i32);

        // Get unknown digest -> ObjectNotFound
        grpc.ready().await.unwrap();
        let g_nf: CasGetResponse = grpc
            .unary(
                Request::new(CasGetRequest {
                    cas_id: Some(CasDataId { id: vec![0x42; 32] }),
                    write_to_disk: false,
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.cas.v1.CASDBService/Get",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(g_nf.outcome, CasOutcome::ObjectNotFound as i32);

        // Load unknown digest -> ObjectNotFound
        grpc.ready().await.unwrap();
        let l_nf: CasLoadResponse = grpc
            .unary(
                Request::new(CasLoadRequest {
                    cas_id: Some(CasDataId { id: vec![0x99; 32] }),
                    write_to_disk: false,
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.cas.v1.CASDBService/Load",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(l_nf.outcome, CasOutcome::ObjectNotFound as i32);

        // Put missing data -> Error response
        grpc.ready().await.unwrap();
        let p_err: CasPutResponse = grpc
            .unary(
                Request::new(CasPutRequest { data: None }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.cas.v1.CASDBService/Put",
                ),
                ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            p_err.contents,
            Some(cas_put_response::Contents::Error(_))
        ));

        // Unimplemented method on CASDBService -> tonic Code::Unimplemented
        grpc.ready().await.unwrap();
        let unimp_res: Result<Response<CasGetResponse>, Status> = grpc
            .unary(
                Request::new(CasGetRequest {
                    cas_id: None,
                    write_to_disk: false,
                }),
                http::uri::PathAndQuery::from_static(
                    "/compilation_cache_service.cas.v1.CASDBService/UnknownMethod",
                ),
                ProstCodec::default(),
            )
            .await;
        assert_eq!(unimp_res.unwrap_err().code(), tonic::Code::Unimplemented);

        handle.shutdown().await;
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn prop_xcode_build_env_for_socket_version_gate(xcode_major in 0u32..=45u32) {
            let sock = Path::new("/tmp/c.sock");
            let env = xcode_build_env_for_socket(sock, xcode_major);
            if xcode_major < 26 {
                proptest::prop_assert!(env.is_empty());
            } else {
                proptest::prop_assert_eq!(env.len(), 3);
                proptest::prop_assert!(env.iter().any(|(k, v)| k == "COMPILATION_CACHE_ENABLE_PLUGIN" && v == "YES"));
            }
        }
    }
}
