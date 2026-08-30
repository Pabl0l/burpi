use crate::shared::http_types::{HttpRequest, HttpResponse};

pub trait RequestFilter: Send + Sync {
    fn apply(&self, request: &mut HttpRequest) -> FilterAction;
}

pub trait ResponseFilter: Send + Sync {
    fn apply(&self, response: &mut HttpResponse) -> FilterAction;
}

pub enum FilterAction {
    Continue,
    Drop,
    Modify,
}

pub struct UserAgentFilter {
    pub user_agent: String,
}

impl RequestFilter for UserAgentFilter {
    fn apply(&self, request: &mut HttpRequest) -> FilterAction {
        request
            .headers
            .insert("User-Agent".into(), self.user_agent.clone());
        FilterAction::Continue
    }
}

pub struct HeaderInjectFilter {
    pub headers: Vec<(String, String)>,
}

impl RequestFilter for HeaderInjectFilter {
    fn apply(&self, request: &mut HttpRequest) -> FilterAction {
        for (name, value) in &self.headers {
            request.headers.insert(name.clone(), value.clone());
        }
        FilterAction::Continue
    }
}

pub struct DropBodyFilter;

impl ResponseFilter for DropBodyFilter {
    fn apply(&self, response: &mut HttpResponse) -> FilterAction {
        response.body = None;
        response.headers.remove("content-length");
        FilterAction::Continue
    }
}

pub struct StatusCodeFilter {
    pub blocked_statuses: Vec<u16>,
}

impl ResponseFilter for StatusCodeFilter {
    fn apply(&self, response: &mut HttpResponse) -> FilterAction {
        if self.blocked_statuses.contains(&response.status_code) {
            FilterAction::Drop
        } else {
            FilterAction::Continue
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::http_types::{HttpMethod, RequestSource};
    use bytes::Bytes;
    use std::collections::HashMap;

    fn make_request() -> HttpRequest {
        HttpRequest {
            id: uuid::Uuid::new_v4(),
            method: HttpMethod::Get,
            url: url::Url::parse("https://example.com/path").unwrap(),
            headers: HashMap::new(),
            body: None,
            source: RequestSource::Proxy,
            timestamp: chrono::Utc::now(),
        }
    }

    fn make_response(status: u16) -> HttpResponse {
        let mut headers = HashMap::new();
        headers.insert("content-length".into(), "42".into());
        HttpResponse {
            status_code: status,
            headers,
            body: Some(Bytes::from_static(b"body")),
            timestamp: chrono::Utc::now(),
            content_length: Some(42),
            content_type: None,
        }
    }

    #[test]
    fn user_agent_filter() {
        let filter = UserAgentFilter {
            user_agent: "Burpi/0.1".into(),
        };
        let mut req = make_request();
        let action = filter.apply(&mut req);
        assert!(matches!(action, FilterAction::Continue));
        assert_eq!(req.headers.get("User-Agent").unwrap(), "Burpi/0.1");
    }

    #[test]
    fn user_agent_filter_overwrites_existing() {
        let filter = UserAgentFilter {
            user_agent: "Burpi/0.1".into(),
        };
        let mut req = make_request();
        req.headers.insert("User-Agent".into(), "curl/7.68".into());
        filter.apply(&mut req);
        assert_eq!(req.headers.get("User-Agent").unwrap(), "Burpi/0.1");
    }

    #[test]
    fn header_inject_filter() {
        let filter = HeaderInjectFilter {
            headers: vec![
                ("X-Forwarded-For".into(), "1.2.3.4".into()),
                ("X-Custom".into(), "value".into()),
            ],
        };
        let mut req = make_request();
        let action = filter.apply(&mut req);
        assert!(matches!(action, FilterAction::Continue));
        assert_eq!(req.headers.get("X-Forwarded-For").unwrap(), "1.2.3.4");
        assert_eq!(req.headers.get("X-Custom").unwrap(), "value");
    }

    #[test]
    fn header_inject_empty() {
        let filter = HeaderInjectFilter { headers: vec![] };
        let mut req = make_request();
        let action = filter.apply(&mut req);
        assert!(matches!(action, FilterAction::Continue));
        assert!(req.headers.is_empty());
    }

    #[test]
    fn drop_body_filter() {
        let filter = DropBodyFilter;
        let mut resp = make_response(200);
        let action = filter.apply(&mut resp);
        assert!(matches!(action, FilterAction::Continue));
        assert!(resp.body.is_none());
        assert!(!resp.headers.contains_key("content-length"));
    }

    #[test]
    fn drop_body_filter_preserves_other_headers() {
        let filter = DropBodyFilter;
        let mut resp = make_response(200);
        resp.headers.insert("x-custom".into(), "keep-me".into());
        filter.apply(&mut resp);
        assert!(resp.body.is_none());
        assert_eq!(resp.headers.get("x-custom").unwrap(), "keep-me");
    }

    #[test]
    fn status_code_filter_blocks() {
        let filter = StatusCodeFilter {
            blocked_statuses: vec![403, 404, 500],
        };
        let mut resp = make_response(403);
        let action = filter.apply(&mut resp);
        assert!(matches!(action, FilterAction::Drop));
    }

    #[test]
    fn status_code_filter_allows() {
        let filter = StatusCodeFilter {
            blocked_statuses: vec![403, 404, 500],
        };
        let mut resp = make_response(200);
        let action = filter.apply(&mut resp);
        assert!(matches!(action, FilterAction::Continue));
    }

    #[test]
    fn status_code_filter_empty_list() {
        let filter = StatusCodeFilter {
            blocked_statuses: vec![],
        };
        let mut resp = make_response(403);
        let action = filter.apply(&mut resp);
        assert!(matches!(action, FilterAction::Continue));
    }
}
