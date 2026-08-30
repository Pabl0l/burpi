use colored::Colorize;

use crate::shared::http_types::{HttpFlow, HttpRequest, HttpResponse};

/// Print HTTP request in readable format.
pub fn print_request(request: &HttpRequest) {
    println!(
        "\n{} {} {}",
        ">>>".bright_green().bold(),
        request.method.to_string().bright_cyan().bold(),
        request.url.to_string().bright_white()
    );

    for (name, value) in &request.headers {
        println!("    {}: {}", name.bright_blue(), value.bright_yellow());
    }

    if let Some(body) = &request.body {
        let body_str = String::from_utf8_lossy(body);
        if !body_str.is_empty() {
            println!("\n{}", body_str);
        }
    }
}

/// Print HTTP response with status color coding and timing.
pub fn print_response(response: &HttpResponse, elapsed_ms: u64) {
    let colored_status = match response.status_code {
        200..=299 => format!("{}", response.status_code).bright_green().bold(),
        300..=399 => format!("{}", response.status_code).bright_cyan().bold(),
        400..=499 => format!("{}", response.status_code).bright_yellow().bold(),
        500..=599 => format!("{}", response.status_code).bright_red().bold(),
        _ => format!("{}", response.status_code).bright_white().bold(),
    };

    println!(
        "\n{} {} {}",
        "<<<".bright_red().bold(),
        colored_status,
        format!("({elapsed_ms}ms)").bright_black()
    );

    for (name, value) in &response.headers {
        println!("    {}: {}", name.bright_blue(), value.bright_yellow());
    }

    if let Some(body) = &response.body {
        let body_str = String::from_utf8_lossy(body);
        if !body_str.is_empty() {
            println!("\n{}", body_str);
        }
    }
}

/// Print a full HTTP flow (request + response).
pub fn print_flow(flow: &HttpFlow) {
    print_request(&flow.request);
    if let Some(response) = &flow.response {
        let elapsed = flow.elapsed_ms.unwrap_or(0);
        print_response(response, elapsed);
    }
    println!("\n{}", "-".repeat(60).bright_black());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn print_request_doesnt_panic() {
        use crate::shared::http_types::{HttpMethod, HttpRequest, RequestSource};
        use bytes::Bytes;
        use uuid::Uuid;

        let mut headers = std::collections::HashMap::new();
        headers.insert("host".into(), "example.com".into());
        headers.insert("content-type".into(), "application/json".into());

        let request = HttpRequest {
            id: Uuid::new_v4(),
            method: HttpMethod::Post,
            url: url::Url::parse("http://example.com/api").unwrap(),
            headers,
            body: Some(Bytes::from(r#"{"key":"value"}"#)),
            source: RequestSource::Repeater,
            timestamp: chrono::Utc::now(),
        };
        print_request(&request);
    }

    #[test]
    fn print_request_empty_body_doesnt_panic() {
        use crate::shared::http_types::{HttpMethod, HttpRequest, RequestSource};
        use uuid::Uuid;

        let request = HttpRequest {
            id: Uuid::new_v4(),
            method: HttpMethod::Get,
            url: url::Url::parse("http://example.com/").unwrap(),
            headers: std::collections::HashMap::new(),
            body: None,
            source: RequestSource::Repeater,
            timestamp: chrono::Utc::now(),
        };
        print_request(&request);
    }

    #[test]
    fn print_response_200_doesnt_panic() {
        let response = HttpResponse {
            status_code: 200,
            headers: std::collections::HashMap::new(),
            body: Some(bytes::Bytes::from("Hello")),
            timestamp: chrono::Utc::now(),
            content_length: Some(5),
            content_type: Some("text/plain".into()),
        };
        print_response(&response, 150);
    }

    #[test]
    fn print_response_500_doesnt_panic() {
        let response = HttpResponse {
            status_code: 500,
            headers: std::collections::HashMap::new(),
            body: Some(bytes::Bytes::from("Error")),
            timestamp: chrono::Utc::now(),
            content_length: Some(5),
            content_type: None,
        };
        print_response(&response, 5000);
    }

    #[test]
    fn print_response_empty_body_doesnt_panic() {
        let response = HttpResponse {
            status_code: 301,
            headers: std::collections::HashMap::new(),
            body: None,
            timestamp: chrono::Utc::now(),
            content_length: None,
            content_type: None,
        };
        print_response(&response, 100);
    }

    #[test]
    fn print_flow_doesnt_panic() {
        use crate::shared::http_types::{
            HttpFlow, HttpMethod, HttpRequest, HttpResponse, RequestSource,
        };
        use bytes::Bytes;
        use uuid::Uuid;

        let request = HttpRequest {
            id: Uuid::new_v4(),
            method: HttpMethod::Get,
            url: url::Url::parse("http://example.com/page").unwrap(),
            headers: std::collections::HashMap::new(),
            body: None,
            source: RequestSource::Repeater,
            timestamp: chrono::Utc::now(),
        };

        let flow = HttpFlow {
            id: Uuid::new_v4(),
            request,
            response: Some(HttpResponse {
                status_code: 200,
                headers: std::collections::HashMap::new(),
                body: Some(Bytes::from("content")),
                timestamp: chrono::Utc::now(),
                content_length: Some(7),
                content_type: None,
            }),
            elapsed_ms: Some(42),
            tags: Vec::new(),
            notes: None,
        };
        print_flow(&flow);
    }
}
