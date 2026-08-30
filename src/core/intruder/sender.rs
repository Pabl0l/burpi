use crate::shared::http_client::SharedHttpClient;

/// IntruderSender is now just an alias for SharedHttpClient.
/// Kept for backward compatibility.
pub type IntruderSender = SharedHttpClient;
