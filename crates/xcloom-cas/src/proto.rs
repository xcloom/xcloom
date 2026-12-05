#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasDataId {
    #[prost(bytes = "vec", tag = "1")]
    pub id: Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasBytes {
    #[prost(oneof = "cas_bytes::Contents", tags = "1, 2")]
    pub contents: Option<cas_bytes::Contents>,
}

pub mod cas_bytes {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Contents {
        #[prost(bytes, tag = "1")]
        Data(Vec<u8>),
        #[prost(string, tag = "2")]
        FilePath(String),
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasObject {
    #[prost(message, optional, tag = "1")]
    pub blob: Option<CasBytes>,
    #[prost(message, repeated, tag = "2")]
    pub references: Vec<CasDataId>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasBlob {
    #[prost(message, optional, tag = "1")]
    pub blob: Option<CasBytes>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ResponseError {
    #[prost(string, tag = "1")]
    pub description: String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasPutRequest {
    #[prost(message, optional, tag = "1")]
    pub data: Option<CasObject>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasPutResponse {
    #[prost(oneof = "cas_put_response::Contents", tags = "1, 2")]
    pub contents: Option<cas_put_response::Contents>,
}

pub mod cas_put_response {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Contents {
        #[prost(message, tag = "1")]
        Error(super::ResponseError),
        #[prost(message, tag = "2")]
        CasId(super::CasDataId),
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasGetRequest {
    #[prost(message, optional, tag = "1")]
    pub cas_id: Option<CasDataId>,
    #[prost(bool, tag = "2")]
    pub write_to_disk: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum CasOutcome {
    Error = 0,
    ObjectNotFound = 1,
    Success = 2,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasGetResponse {
    #[prost(enumeration = "CasOutcome", tag = "1")]
    pub outcome: i32,
    #[prost(oneof = "cas_get_response::Contents", tags = "2, 3")]
    pub contents: Option<cas_get_response::Contents>,
}

pub mod cas_get_response {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Contents {
        #[prost(message, tag = "2")]
        Error(super::ResponseError),
        #[prost(message, tag = "3")]
        Data(super::CasObject),
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasSaveRequest {
    #[prost(message, optional, tag = "1")]
    pub data: Option<CasBlob>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasSaveResponse {
    #[prost(oneof = "cas_save_response::Contents", tags = "1, 2")]
    pub contents: Option<cas_save_response::Contents>,
}

pub mod cas_save_response {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Contents {
        #[prost(message, tag = "1")]
        Error(super::ResponseError),
        #[prost(message, tag = "2")]
        CasId(super::CasDataId),
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasLoadRequest {
    #[prost(message, optional, tag = "1")]
    pub cas_id: Option<CasDataId>,
    #[prost(bool, tag = "2")]
    pub write_to_disk: bool,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CasLoadResponse {
    #[prost(enumeration = "CasOutcome", tag = "1")]
    pub outcome: i32,
    #[prost(oneof = "cas_load_response::Contents", tags = "2, 3")]
    pub contents: Option<cas_load_response::Contents>,
}

pub mod cas_load_response {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Contents {
        #[prost(message, tag = "2")]
        Error(super::ResponseError),
        #[prost(message, tag = "3")]
        Data(super::CasBlob),
    }
}

// --- compilation_cache_service.keyvalue.v1 ---

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct KvValue {
    #[prost(map = "string, bytes", tag = "1")]
    pub entries: ::std::collections::HashMap<String, Vec<u8>>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetValueRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum KvOutcome {
    Error = 0,
    KeyNotFound = 1,
    Success = 2,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetValueResponse {
    #[prost(enumeration = "KvOutcome", tag = "1")]
    pub outcome: i32,
    #[prost(oneof = "get_value_response::Contents", tags = "2, 3")]
    pub contents: Option<get_value_response::Contents>,
}

pub mod get_value_response {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Contents {
        #[prost(message, tag = "2")]
        Error(super::ResponseError),
        #[prost(message, tag = "3")]
        Value(super::KvValue),
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PutValueRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    #[prost(message, optional, tag = "2")]
    pub value: Option<KvValue>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PutValueResponse {
    #[prost(message, optional, tag = "1")]
    pub error: Option<ResponseError>,
}
