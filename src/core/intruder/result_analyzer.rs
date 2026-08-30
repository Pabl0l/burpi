use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::core::scanner::findings::Severity;
use crate::shared::http_types::{HttpRequest, HttpResponse};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntruderResult {
    pub index: usize,
    pub request: HttpRequest,
    pub response: Option<HttpResponse>,
    pub elapsed: Duration,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntruderAnalysis {
    pub results: Vec<IntruderResult>,
    pub anomalies: Vec<Anomaly>,
    pub stats: AttackStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anomaly {
    pub index: usize,
    pub anomaly_type: AnomalyType,
    pub description: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AnomalyType {
    StatusChange,
    LengthChange,
    TimeAnomaly,
    ErrorPattern,
    ReflectedPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackStats {
    pub total_requests: usize,
    pub successful_requests: usize,
    pub failed_requests: usize,
    pub avg_response_time: Duration,
    pub min_response_time: Duration,
    pub max_response_time: Duration,
    pub status_distribution: HashMap<u16, usize>,
    pub avg_response_length: usize,
}

pub fn analyze_results(results: &[IntruderResult]) -> IntruderAnalysis {
    let anomalies = find_anomalies(results);
    let stats = compute_stats(results);

    IntruderAnalysis {
        results: results.to_vec(),
        anomalies,
        stats,
    }
}

fn find_anomalies(results: &[IntruderResult]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();

    if results.is_empty() {
        return anomalies;
    }

    let baseline = results
        .iter()
        .find(|r| r.response.is_some() && r.error.is_none())
        .and_then(|r| r.response.as_ref());

    if let Some(baseline) = baseline {
        let baseline_status = baseline.status_code;
        let baseline_length = baseline.body.as_ref().map(|b| b.len()).unwrap_or(0);

        for result in results {
            if let Some(response) = &result.response {
                if response.status_code != baseline_status {
                    anomalies.push(Anomaly {
                        index: result.index,
                        anomaly_type: AnomalyType::StatusChange,
                        description: format!(
                            "Status changed: {} -> {}",
                            baseline_status, response.status_code
                        ),
                        severity: if response.status_code == 200 {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                    });
                }

                let current_length = response.body.as_ref().map(|b| b.len()).unwrap_or(0);
                if baseline_length > 0 {
                    let diff = (current_length as f64 - baseline_length as f64).abs()
                        / baseline_length as f64;
                    if diff > 0.2 {
                        anomalies.push(Anomaly {
                            index: result.index,
                            anomaly_type: AnomalyType::LengthChange,
                            description: format!(
                                "Response length changed: {} -> {} ({:.0}% diff)",
                                baseline_length,
                                current_length,
                                diff * 100.0
                            ),
                            severity: Severity::Medium,
                        });
                    }
                }

                if let Some(body) = &response.body {
                    let body_str = String::from_utf8_lossy(body);
                    if body_str.contains("error") || body_str.contains("exception") {
                        anomalies.push(Anomaly {
                            index: result.index,
                            anomaly_type: AnomalyType::ErrorPattern,
                            description: "Response contains error message".to_string(),
                            severity: Severity::Low,
                        });
                    }
                }

                if result.elapsed > Duration::from_secs(3) {
                    anomalies.push(Anomaly {
                        index: result.index,
                        anomaly_type: AnomalyType::TimeAnomaly,
                        description: format!("Slow response: {}ms", result.elapsed.as_millis()),
                        severity: Severity::Info,
                    });
                }
            }
        }
    }

    anomalies
}

fn compute_stats(results: &[IntruderResult]) -> AttackStats {
    let total = results.len();
    let successful = results
        .iter()
        .filter(|r| r.response.is_some() && r.error.is_none())
        .count();
    let failed = total - successful;

    let times: Vec<Duration> = results.iter().map(|r| r.elapsed).collect();
    let avg_time = if !times.is_empty() {
        times.iter().sum::<Duration>() / times.len() as u32
    } else {
        Duration::ZERO
    };
    let min_time = times.iter().copied().min().unwrap_or(Duration::ZERO);
    let max_time = times.iter().copied().max().unwrap_or(Duration::ZERO);

    let mut status_dist = HashMap::new();
    for result in results {
        if let Some(response) = &result.response {
            *status_dist.entry(response.status_code).or_insert(0) += 1;
        }
    }

    let total_length: usize = results
        .iter()
        .filter_map(|r| r.response.as_ref())
        .filter_map(|r| r.body.as_ref())
        .map(|b| b.len())
        .sum();
    let avg_length = total_length.checked_div(successful).unwrap_or(0);

    AttackStats {
        total_requests: total,
        successful_requests: successful,
        failed_requests: failed,
        avg_response_time: avg_time,
        min_response_time: min_time,
        max_response_time: max_time,
        status_distribution: status_dist,
        avg_response_length: avg_length,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn make_result(index: usize, status: u16, body: &str, elapsed_ms: u64) -> IntruderResult {
        IntruderResult {
            index,
            request: crate::shared::http_types::HttpRequest {
                id: uuid::Uuid::new_v4(),
                method: crate::shared::http_types::HttpMethod::Get,
                url: url::Url::parse("http://target.com").unwrap(),
                headers: HashMap::new(),
                body: None,
                timestamp: chrono::Utc::now(),
                source: crate::shared::http_types::RequestSource::Intruder,
            },
            response: Some(HttpResponse {
                status_code: status,
                headers: HashMap::new(),
                body: Some(Bytes::from(body.to_string())),
                timestamp: chrono::Utc::now(),
                content_length: Some(body.len() as u64),
                content_type: Some("text/html".into()),
            }),
            elapsed: Duration::from_millis(elapsed_ms),
            error: None,
        }
    }

    fn make_error_result(index: usize) -> IntruderResult {
        IntruderResult {
            index,
            request: crate::shared::http_types::HttpRequest {
                id: uuid::Uuid::new_v4(),
                method: crate::shared::http_types::HttpMethod::Get,
                url: url::Url::parse("http://target.com").unwrap(),
                headers: HashMap::new(),
                body: None,
                timestamp: chrono::Utc::now(),
                source: crate::shared::http_types::RequestSource::Intruder,
            },
            response: None,
            elapsed: Duration::from_millis(100),
            error: Some("Connection refused".into()),
        }
    }

    #[test]
    fn analyze_empty_results() {
        let analysis = analyze_results(&[]);
        assert!(analysis.anomalies.is_empty());
        assert_eq!(analysis.stats.total_requests, 0);
    }

    #[test]
    fn analyze_single_result() {
        let results = vec![make_result(1, 200, "OK", 50)];
        let analysis = analyze_results(&results);
        assert!(analysis.anomalies.is_empty());
        assert_eq!(analysis.stats.total_requests, 1);
        assert_eq!(analysis.stats.successful_requests, 1);
        assert_eq!(analysis.stats.failed_requests, 0);
    }

    #[test]
    fn detect_status_change() {
        let results = vec![
            make_result(1, 200, "OK", 50),
            make_result(2, 403, "Forbidden", 50),
        ];
        let analysis = analyze_results(&results);
        let status_anomalies: Vec<_> = analysis
            .anomalies
            .iter()
            .filter(|a| matches!(a.anomaly_type, AnomalyType::StatusChange))
            .collect();
        assert_eq!(status_anomalies.len(), 1);
        assert!(status_anomalies[0].description.contains("200"));
        assert!(status_anomalies[0].description.contains("403"));
    }

    #[test]
    fn detect_status_change_to_200_is_high_severity() {
        let results = vec![
            make_result(1, 403, "Forbidden", 50),
            make_result(2, 200, "OK", 50),
        ];
        let analysis = analyze_results(&results);
        let status_anomaly = analysis
            .anomalies
            .iter()
            .find(|a| matches!(a.anomaly_type, AnomalyType::StatusChange))
            .unwrap();
        assert!(matches!(status_anomaly.severity, Severity::High));
    }

    #[test]
    fn detect_length_change() {
        let results = vec![
            make_result(1, 200, "short", 50),
            make_result(2, 200, "a".repeat(100).as_str(), 50),
        ];
        let analysis = analyze_results(&results);
        let length_anomalies: Vec<_> = analysis
            .anomalies
            .iter()
            .filter(|a| matches!(a.anomaly_type, AnomalyType::LengthChange))
            .collect();
        assert!(!length_anomalies.is_empty());
    }

    #[test]
    fn no_length_change_within_threshold() {
        let results = vec![
            make_result(1, 200, "hello", 50),
            make_result(2, 200, "hello!", 50), // 20% diff, not >20%
        ];
        let analysis = analyze_results(&results);
        let length_anomalies: Vec<_> = analysis
            .anomalies
            .iter()
            .filter(|a| matches!(a.anomaly_type, AnomalyType::LengthChange))
            .collect();
        assert!(length_anomalies.is_empty());
    }

    #[test]
    fn detect_error_pattern() {
        let results = vec![
            make_result(1, 200, "OK", 50),
            make_result(2, 500, "Internal server error occurred", 50),
        ];
        let analysis = analyze_results(&results);
        let error_anomalies: Vec<_> = analysis
            .anomalies
            .iter()
            .filter(|a| matches!(a.anomaly_type, AnomalyType::ErrorPattern))
            .collect();
        assert!(!error_anomalies.is_empty());
    }

    #[test]
    fn detect_time_anomaly() {
        let results = vec![
            make_result(1, 200, "fast", 50),
            make_result(2, 200, "slow", 5000), // >3s
        ];
        let analysis = analyze_results(&results);
        let time_anomalies: Vec<_> = analysis
            .anomalies
            .iter()
            .filter(|a| matches!(a.anomaly_type, AnomalyType::TimeAnomaly))
            .collect();
        assert_eq!(time_anomalies.len(), 1);
    }

    #[test]
    fn stats_correct_counts() {
        let results = vec![
            make_result(1, 200, "a", 100),
            make_result(2, 200, "b", 200),
            make_result(3, 404, "c", 300),
            make_error_result(4),
        ];
        let analysis = analyze_results(&results);
        assert_eq!(analysis.stats.total_requests, 4);
        assert_eq!(analysis.stats.successful_requests, 3);
        assert_eq!(analysis.stats.failed_requests, 1);
    }

    #[test]
    fn stats_status_distribution() {
        let results = vec![
            make_result(1, 200, "a", 50),
            make_result(2, 200, "b", 50),
            make_result(3, 404, "c", 50),
        ];
        let analysis = analyze_results(&results);
        assert_eq!(*analysis.stats.status_distribution.get(&200).unwrap(), 2);
        assert_eq!(*analysis.stats.status_distribution.get(&404).unwrap(), 1);
    }

    #[test]
    fn stats_avg_response_time() {
        let results = vec![make_result(1, 200, "a", 100), make_result(2, 200, "b", 300)];
        let analysis = analyze_results(&results);
        assert_eq!(analysis.stats.avg_response_time, Duration::from_millis(200));
    }

    #[test]
    fn stats_min_max_response_time() {
        let results = vec![make_result(1, 200, "a", 50), make_result(2, 200, "b", 500)];
        let analysis = analyze_results(&results);
        assert_eq!(analysis.stats.min_response_time, Duration::from_millis(50));
        assert_eq!(analysis.stats.max_response_time, Duration::from_millis(500));
    }

    #[test]
    fn stats_avg_response_length() {
        let results = vec![
            make_result(1, 200, "ab", 50),
            make_result(2, 200, "abcd", 50),
        ];
        let analysis = analyze_results(&results);
        assert_eq!(analysis.stats.avg_response_length, 3); // (2+4)/2
    }

    #[test]
    fn stats_all_failed() {
        let results = vec![make_error_result(1), make_error_result(2)];
        let analysis = analyze_results(&results);
        assert_eq!(analysis.stats.successful_requests, 0);
        assert_eq!(analysis.stats.failed_requests, 2);
        assert_eq!(analysis.stats.avg_response_length, 0);
    }

    #[test]
    fn multiple_anomalies_on_same_result() {
        let results = vec![
            make_result(1, 200, "baseline", 50),
            make_result(2, 500, "error: something broke", 5000),
        ];
        let analysis = analyze_results(&results);
        // Should detect: status change + error pattern + time anomaly
        let anomaly_indices: Vec<usize> = analysis.anomalies.iter().map(|a| a.index).collect();
        assert!(anomaly_indices.contains(&2));
        assert!(analysis.anomalies.len() >= 2);
    }

    #[test]
    fn analyze_with_mixed_errors_and_success() {
        let results = vec![
            make_result(1, 200, "OK", 50),
            make_error_result(2),
            make_result(3, 200, "OK", 50),
        ];
        let analysis = analyze_results(&results);
        // Only results 1 and 3 are successful (used as baseline)
        // Result 2 has no response so no anomaly detection for it
        assert_eq!(analysis.stats.total_requests, 3);
        assert_eq!(analysis.stats.successful_requests, 2);
        assert_eq!(analysis.stats.failed_requests, 1);
    }
}
