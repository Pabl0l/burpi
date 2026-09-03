use crate::shared::error::BurpResult;
use crate::shared::http_client::SharedHttpClient;
use crate::shared::http_types::HttpRequest;
use crate::shared::tls::TlsManager;
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

use super::attack_modes::{AttackMode, PayloadPosition};
use super::result_analyzer::IntruderResult;

pub struct IntruderRunner {
    tls_manager: Arc<TlsManager>,
    max_concurrent: usize,
    delay: Duration,
    timeout: Duration,
}

impl IntruderRunner {
    pub fn new(
        tls_manager: Arc<TlsManager>,
        max_concurrent: usize,
        delay_ms: u64,
        timeout_ms: u64,
    ) -> Self {
        Self {
            tls_manager,
            max_concurrent,
            delay: Duration::from_millis(delay_ms),
            timeout: Duration::from_millis(timeout_ms),
        }
    }

    pub async fn run(
        &self,
        mut attack: Box<dyn AttackMode>,
        template: &HttpRequest,
        positions: &[PayloadPosition],
    ) -> BurpResult<Vec<IntruderResult>> {
        let total = attack.total_requests();
        info!("Starting attack with {total} requests");

        let sender = Arc::new(SharedHttpClient::new(
            self.tls_manager.clone(),
            self.timeout,
        ));

        let mut results = Vec::new();
        let mut index = 0;

        while let Some(request) = attack.next_request(template, positions) {
            index += 1;

            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }

            let start = std::time::Instant::now();
            let result = match sender.send(&request).await {
                Ok((response, _)) => IntruderResult {
                    index,
                    request,
                    response: Some(response),
                    elapsed: start.elapsed(),
                    error: None,
                },
                Err(e) => IntruderResult {
                    index,
                    request,
                    response: None,
                    elapsed: start.elapsed(),
                    error: Some(e.to_string()),
                },
            };

            results.push(result);

            // Respect max_concurrent by yielding
            if index % self.max_concurrent == 0 {
                tokio::task::yield_now().await;
            }
        }

        info!("Attack completed: {} requests sent", results.len());
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_runner() {
        let tls = Arc::new(TlsManager::new().unwrap());
        let runner = IntruderRunner::new(tls, 10, 100, 5000);
        assert_eq!(runner.max_concurrent, 10);
        assert_eq!(runner.delay, Duration::from_millis(100));
        assert_eq!(runner.timeout, Duration::from_millis(5000));
    }

    #[test]
    fn runner_zero_delay() {
        let tls = Arc::new(TlsManager::new().unwrap());
        let runner = IntruderRunner::new(tls, 1, 0, 1000);
        assert!(runner.delay.is_zero());
    }
}
