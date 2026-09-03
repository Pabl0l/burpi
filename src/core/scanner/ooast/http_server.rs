use axum::{
    extract::{ConnectInfo, State},
    http::StatusCode,
    routing::any,
    Router,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, info};

use super::{HttpRequestData, OoastCallback};

/// Shared state for the HTTP callback server.
struct HttpCallbackState {
    callback_tx: mpsc::UnboundedSender<OoastCallback>,
    base_domain: String,
}

/// HTTP server that receives OOAST callbacks.
pub struct HttpServer {
    listen_addr: SocketAddr,
    base_domain: String,
    callback_tx: mpsc::UnboundedSender<OoastCallback>,
}

impl HttpServer {
    pub fn new(
        listen_addr: SocketAddr,
        base_domain: String,
        callback_tx: mpsc::UnboundedSender<OoastCallback>,
    ) -> Self {
        Self {
            listen_addr,
            base_domain,
            callback_tx,
        }
    }

    pub async fn run(self) -> Result<(), String> {
        let state = Arc::new(HttpCallbackState {
            callback_tx: self.callback_tx,
            base_domain: self.base_domain,
        });

        let app = Router::new()
            .route("/", any(handle_callback))
            .route("/*path", any(handle_callback))
            .with_state(state);

        let listener = tokio::net::TcpListener::bind(self.listen_addr)
            .await
            .map_err(|e| format!("Failed to bind HTTP server on {}: {}", self.listen_addr, e))?;

        info!("OOAST HTTP server listening on {}", self.listen_addr);

        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .map_err(|e| format!("HTTP server error: {}", e))
    }
}

async fn handle_callback(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<HttpCallbackState>>,
    axum::http::request::Parts {
        method,
        uri,
        headers,
        ..
    }: axum::http::request::Parts,
    body: String,
) -> StatusCode {
    let path = uri.path().to_string();
    let query_params: HashMap<String, String> = uri
        .query()
        .map(|q| {
            q.split('&')
                .filter_map(|pair| {
                    let mut parts = pair.splitn(2, '=');
                    let key = parts.next()?.to_string();
                    let value = parts.next().unwrap_or("").to_string();
                    Some((key, value))
                })
                .collect()
        })
        .unwrap_or_default();

    // Extract hostname from Host header or authority
    let hostname = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();

    debug!(
        "HTTP callback: {} {} from {} (host={})",
        method, path, addr, hostname
    );

    // Extract token from hostname
    let suffix = format!(".{}", state.base_domain);
    let token = if let Some(rest) = hostname.strip_suffix(&suffix) {
        if !rest.is_empty() {
            Some(rest.to_string())
        } else {
            None
        }
    } else {
        None
    };

    let token = match token {
        Some(t) => t,
        None => {
            debug!("No OOAST token in hostname: {}", hostname);
            return StatusCode::NOT_FOUND;
        }
    };

    // Convert headers to HashMap
    let header_map: HashMap<String, String> = headers
        .iter()
        .filter_map(|(k, v)| {
            let val = v.to_str().ok()?.to_string();
            Some((k.as_str().to_lowercase(), val))
        })
        .collect();

    let request_data = HttpRequestData {
        method: method.to_string(),
        path: path.clone(),
        headers: header_map,
        query_params,
        body: if body.is_empty() { None } else { Some(body) },
        source_ip: addr,
    };

    let protocol = if path.contains("https") {
        "https"
    } else {
        "http"
    };

    let cb = OoastCallback {
        token,
        protocol: protocol.to_string(),
        remote_ip: addr,
        request_data: Some(request_data),
        dns_record_type: None,
        dns_query_name: None,
        timestamp: chrono::Utc::now(),
    };

    let _ = state.callback_tx.send(cb);

    // Return 200 OK with empty body (or we could return a tracking pixel)
    StatusCode::OK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_query_params_empty() {
        let uri: axum::http::Uri = "/test".parse().unwrap();
        let params: HashMap<String, String> = uri
            .query()
            .map(|q| {
                q.split('&')
                    .filter_map(|pair| {
                        let mut parts = pair.splitn(2, '=');
                        let key = parts.next()?.to_string();
                        let value = parts.next().unwrap_or("").to_string();
                        Some((key, value))
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert!(params.is_empty());
    }

    #[test]
    fn parse_query_params_single() {
        let uri: axum::http::Uri = "/test?foo=bar".parse().unwrap();
        let params: HashMap<String, String> = uri
            .query()
            .map(|q| {
                q.split('&')
                    .filter_map(|pair| {
                        let mut parts = pair.splitn(2, '=');
                        let key = parts.next()?.to_string();
                        let value = parts.next().unwrap_or("").to_string();
                        Some((key, value))
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(params.get("foo").unwrap(), "bar");
    }

    #[test]
    fn parse_query_params_multiple() {
        let uri: axum::http::Uri = "/test?foo=bar&baz=qux&hello=world".parse().unwrap();
        let params: HashMap<String, String> = uri
            .query()
            .map(|q| {
                q.split('&')
                    .filter_map(|pair| {
                        let mut parts = pair.splitn(2, '=');
                        let key = parts.next()?.to_string();
                        let value = parts.next().unwrap_or("").to_string();
                        Some((key, value))
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(params.len(), 3);
        assert_eq!(params.get("foo").unwrap(), "bar");
        assert_eq!(params.get("baz").unwrap(), "qux");
        assert_eq!(params.get("hello").unwrap(), "world");
    }

    #[test]
    fn parse_query_params_value_with_equals() {
        let uri: axum::http::Uri = "/test?token=abc=def".parse().unwrap();
        let params: HashMap<String, String> = uri
            .query()
            .map(|q| {
                q.split('&')
                    .filter_map(|pair| {
                        let mut parts = pair.splitn(2, '=');
                        let key = parts.next()?.to_string();
                        let value = parts.next().unwrap_or("").to_string();
                        Some((key, value))
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(params.get("token").unwrap(), "abc=def");
    }
}
