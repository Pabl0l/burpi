pub mod config;
pub mod decode_mode;
pub mod error;
pub mod http_client;
pub mod http_types;
pub mod report;
pub mod scope;
pub mod storage;
pub mod text_utils;
pub mod tls;

#[cfg(test)]
pub mod test_utils;

// Re-exports públicos para uso conveniente
pub use decode_mode::DecodeMode;
pub use error::{BurpError, BurpResult};
pub use http_client::SharedHttpClient;
