use bytes::Bytes;
use url::Url;

use crate::shared::http_types::HttpRequest;

/// Marker for payload injection positions.
/// Using ASCII `[*]` ensures URL parsing won't percent-encode it.
const MARKER: &str = "[*]";

#[derive(Debug, Clone)]
pub struct PayloadPosition {
    pub field: PayloadField,
    pub byte_start: usize,
    pub byte_end: usize,
    pub original_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadField {
    Url,
    Header(String),
    Body,
}

pub trait AttackMode: Send + Sync {
    fn next_request(
        &mut self,
        request: &HttpRequest,
        positions: &[PayloadPosition],
    ) -> Option<HttpRequest>;
    fn total_requests(&self) -> usize;
}

// ── SNIPER ───────────────────────────────────────────────────────

pub struct SniperMode {
    payloads: Vec<String>,
    current_position: usize,
    current_payload: usize,
}

impl SniperMode {
    pub fn new(payloads: Vec<String>) -> Self {
        Self {
            payloads,
            current_position: 0,
            current_payload: 0,
        }
    }
}

impl AttackMode for SniperMode {
    fn next_request(
        &mut self,
        request: &HttpRequest,
        positions: &[PayloadPosition],
    ) -> Option<HttpRequest> {
        if positions.is_empty() || self.payloads.is_empty() {
            return None;
        }
        if self.current_position >= positions.len() {
            return None;
        }
        if self.current_payload >= self.payloads.len() {
            self.current_payload = 0;
            self.current_position += 1;
            if self.current_position >= positions.len() {
                return None;
            }
        }
        let payload = &self.payloads[self.current_payload];
        let position = &positions[self.current_position];
        self.current_payload += 1;
        Some(inject_payload(request, position, payload))
    }

    fn total_requests(&self) -> usize {
        self.payloads.len()
    }
}

// ── BATTERING RAM ────────────────────────────────────────────────

pub struct BatteringRamMode {
    payloads: Vec<String>,
    current_payload: usize,
}

impl BatteringRamMode {
    pub fn new(payloads: Vec<String>) -> Self {
        Self {
            payloads,
            current_payload: 0,
        }
    }
}

impl AttackMode for BatteringRamMode {
    fn next_request(
        &mut self,
        request: &HttpRequest,
        positions: &[PayloadPosition],
    ) -> Option<HttpRequest> {
        if self.current_payload >= self.payloads.len() {
            return None;
        }
        let payload = &self.payloads[self.current_payload];
        self.current_payload += 1;
        let payload_refs: Vec<&str> = positions.iter().map(|_| payload.as_str()).collect();
        Some(inject_payloads_batch(request, positions, &payload_refs))
    }

    fn total_requests(&self) -> usize {
        self.payloads.len()
    }
}

// ── PITCHFORK ────────────────────────────────────────────────────

pub struct PitchforkMode {
    payload_sets: Vec<Vec<String>>,
    current_index: usize,
}

impl PitchforkMode {
    pub fn new(payload_sets: Vec<Vec<String>>) -> Self {
        Self {
            payload_sets,
            current_index: 0,
        }
    }
}

impl AttackMode for PitchforkMode {
    fn next_request(
        &mut self,
        request: &HttpRequest,
        positions: &[PayloadPosition],
    ) -> Option<HttpRequest> {
        let max_len = self.payload_sets.iter().map(|s| s.len()).min().unwrap_or(0);
        if self.payload_sets.is_empty() || self.current_index >= max_len {
            return None;
        }
        let mut payload_refs: Vec<&str> = Vec::with_capacity(positions.len());
        for (i, _position) in positions.iter().enumerate() {
            if let Some(payload_set) = self.payload_sets.get(i) {
                if let Some(payload) = payload_set.get(self.current_index) {
                    payload_refs.push(payload.as_str());
                }
            }
        }
        self.current_index += 1;
        Some(inject_payloads_batch(request, positions, &payload_refs))
    }

    fn total_requests(&self) -> usize {
        self.payload_sets.iter().map(|s| s.len()).min().unwrap_or(0)
    }
}

// ── CLUSTER BOMB ─────────────────────────────────────────────────

pub struct ClusterBombMode {
    payload_sets: Vec<Vec<String>>,
    indices: Vec<usize>,
    first: bool,
}

impl ClusterBombMode {
    pub fn new(payload_sets: Vec<Vec<String>>) -> Self {
        let len = payload_sets.len();
        Self {
            payload_sets,
            indices: vec![0; len],
            first: true,
        }
    }
}

impl AttackMode for ClusterBombMode {
    fn next_request(
        &mut self,
        request: &HttpRequest,
        positions: &[PayloadPosition],
    ) -> Option<HttpRequest> {
        if self.payload_sets.is_empty() {
            return None;
        }
        if self.first {
            self.first = false;
        } else {
            let mut carry = true;
            for i in (0..self.payload_sets.len()).rev() {
                if carry {
                    self.indices[i] += 1;
                    if self.indices[i] >= self.payload_sets[i].len() {
                        self.indices[i] = 0;
                    } else {
                        carry = false;
                    }
                }
            }
            if carry {
                return None;
            }
        }
        let mut payload_refs: Vec<&str> = Vec::with_capacity(positions.len());
        for (i, _position) in positions.iter().enumerate() {
            if let Some(payload_set) = self.payload_sets.get(i) {
                if let Some(payload) = payload_set.get(self.indices[i]) {
                    payload_refs.push(payload.as_str());
                }
            }
        }
        Some(inject_payloads_batch(request, positions, &payload_refs))
    }

    fn total_requests(&self) -> usize {
        self.payload_sets.iter().map(|s| s.len()).product()
    }
}

// ── HELPERS ──────────────────────────────────────────────────────

pub fn inject_payloads_batch(
    request: &HttpRequest,
    positions: &[PayloadPosition],
    payloads: &[&str],
) -> HttpRequest {
    let mut modified = request.clone();

    // Group positions by field
    let mut url_pairs: Vec<(usize, usize, &str)> = Vec::new();
    let mut header_pairs: std::collections::HashMap<String, Vec<(usize, usize, &str)>> =
        std::collections::HashMap::new();
    let mut body_pairs: Vec<(usize, usize, &str)> = Vec::new();

    for (pos, payload) in positions.iter().zip(payloads.iter()) {
        match &pos.field {
            PayloadField::Url => {
                url_pairs.push((pos.byte_start, pos.byte_end, payload));
            }
            PayloadField::Header(name) => {
                header_pairs.entry(name.clone()).or_default().push((
                    pos.byte_start,
                    pos.byte_end,
                    payload,
                ));
            }
            PayloadField::Body => {
                body_pairs.push((pos.byte_start, pos.byte_end, payload));
            }
        }
    }

    // Replace URL markers
    if !url_pairs.is_empty() {
        url_pairs.sort_by_key(|p| p.0);
        let url_bytes = modified.url.as_str().as_bytes();
        let mut new_url = Vec::with_capacity(url_bytes.len());
        let mut last = 0;
        for (start, end, payload) in &url_pairs {
            new_url.extend_from_slice(&url_bytes[last..*start]);
            new_url.extend_from_slice(payload.as_bytes());
            last = *end;
        }
        new_url.extend_from_slice(&url_bytes[last..]);
        if let Ok(s) = String::from_utf8(new_url) {
            if let Ok(parsed) = Url::parse(&s) {
                modified.url = parsed;
            }
        }
    }

    // Replace header markers
    for (name, pairs) in &header_pairs {
        if let Some(value) = modified.headers.get(name) {
            let mut sorted = pairs.clone();
            sorted.sort_by_key(|p| p.0);
            let bytes = value.as_bytes();
            let mut new_val = Vec::with_capacity(bytes.len());
            let mut last = 0;
            for (start, end, payload) in &sorted {
                new_val.extend_from_slice(&bytes[last..*start]);
                new_val.extend_from_slice(payload.as_bytes());
                last = *end;
            }
            new_val.extend_from_slice(&bytes[last..]);
            if let Ok(s) = String::from_utf8(new_val) {
                modified.headers.insert(name.clone(), s);
            }
        }
    }

    // Replace body markers
    if !body_pairs.is_empty() {
        if let Some(ref body) = modified.body {
            let mut sorted = body_pairs.clone();
            sorted.sort_by_key(|p| p.0);
            let mut new_body = Vec::with_capacity(body.len());
            let mut last = 0;
            for (start, end, payload) in &sorted {
                new_body.extend_from_slice(&body[last..*start]);
                new_body.extend_from_slice(payload.as_bytes());
                last = *end;
            }
            new_body.extend_from_slice(&body[last..]);
            modified.body = Some(Bytes::from(new_body));
        }
    }

    modified
}

pub fn inject_payload(
    request: &HttpRequest,
    position: &PayloadPosition,
    payload: &str,
) -> HttpRequest {
    inject_payloads_batch(request, std::slice::from_ref(position), &[payload])
}

pub fn find_payload_positions(request: &HttpRequest) -> Vec<PayloadPosition> {
    let mut positions = Vec::new();

    let url_str = request.url.as_str().to_string();
    find_marker(&url_str, PayloadField::Url, &mut positions);

    for (name, value) in &request.headers {
        find_marker(value, PayloadField::Header(name.clone()), &mut positions);
    }

    if let Some(ref body) = request.body {
        let body_str = String::from_utf8_lossy(body).to_string();
        find_marker(&body_str, PayloadField::Body, &mut positions);
    }

    positions
}

fn find_marker(text: &str, field: PayloadField, positions: &mut Vec<PayloadPosition>) {
    let mut start = 0;
    while let Some(s) = text[start..].find(MARKER) {
        let abs_start = start + s;
        let abs_end = abs_start + MARKER.len();
        positions.push(PayloadPosition {
            field: field.clone(),
            byte_start: abs_start,
            byte_end: abs_end,
            original_value: MARKER.to_string(),
        });
        start = abs_end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::collections::HashMap;
    use uuid::Uuid;
    use crate::shared::http_types::RequestSource;

    fn make_request(url: &str) -> HttpRequest {
        HttpRequest {
            id: Uuid::new_v4(),
            method: crate::shared::http_types::HttpMethod::Get,
            url: Url::parse(url).unwrap(),
            headers: HashMap::new(),
            body: None,
            timestamp: Utc::now(),
            source: RequestSource::Intruder,
        }
    }

    // ── find_payload_positions ────────────────────────────────────

    #[test]
    fn find_positions_in_url() {
        let req = make_request("http://target.com/page?id=[*]");
        let positions = find_payload_positions(&req);
        assert_eq!(positions.len(), 1);
        assert_eq!(positions[0].field, PayloadField::Url);
    }

    #[test]
    fn find_positions_in_header() {
        let mut req = make_request("http://target.com");
        req.headers
            .insert("Authorization".into(), "Bearer [*]".into());
        let positions = find_payload_positions(&req);
        assert_eq!(positions.len(), 1);
        assert_eq!(
            positions[0].field,
            PayloadField::Header("Authorization".into())
        );
    }

    #[test]
    fn find_positions_in_body() {
        let mut req = make_request("http://target.com");
        req.body = Some(Bytes::from("user=[*]&pass=x"));
        let positions = find_payload_positions(&req);
        assert_eq!(positions.len(), 1);
        assert_eq!(positions[0].field, PayloadField::Body);
    }

    #[test]
    fn find_positions_multiple() {
        let mut req = make_request("http://target.com/[*]/view");
        req.headers.insert("X-Token".into(), "[*]".into());
        req.body = Some(Bytes::from("data=[*]"));
        let positions = find_payload_positions(&req);
        assert_eq!(positions.len(), 3);
    }

    #[test]
    fn find_positions_none() {
        let req = make_request("http://target.com/clean");
        let positions = find_payload_positions(&req);
        assert!(positions.is_empty());
    }

    #[test]
    fn find_positions_two_in_same_field() {
        let req = make_request("http://target.com/?a=[*]&b=[*]");
        let positions = find_payload_positions(&req);
        assert_eq!(positions.len(), 2);
    }

    // ── inject_payload ────────────────────────────────────────────

    #[test]
    fn inject_url_payload() {
        let req = make_request("http://target.com/page?id=[*]");
        let positions = find_payload_positions(&req);
        let modified = inject_payload(&req, &positions[0], "123");
        assert!(modified.url.as_str().contains("id=123"));
    }

    #[test]
    fn inject_header_payload() {
        let mut req = make_request("http://target.com");
        req.headers.insert("X-User".into(), "[*]".into());
        let positions = find_payload_positions(&req);
        let modified = inject_payload(&req, &positions[0], "admin");
        assert_eq!(modified.headers.get("X-User").unwrap(), "admin");
    }

    #[test]
    fn inject_body_payload() {
        let mut req = make_request("http://target.com");
        req.body = Some(Bytes::from("user=[*]"));
        let positions = find_payload_positions(&req);
        let modified = inject_payload(&req, &positions[0], "root");
        assert_eq!(
            String::from_utf8_lossy(modified.body.as_ref().unwrap()),
            "user=root"
        );
    }

    // ── SNIPER ────────────────────────────────────────────────────

    #[test]
    fn sniper_one_position_one_payload() {
        let req = make_request("http://target.com/?id=[*]");
        let positions = find_payload_positions(&req);
        let mut sniper = SniperMode::new(vec!["a".into()]);

        let r1 = sniper.next_request(&req, &positions).unwrap();
        assert!(r1.url.as_str().contains("id=a"));
        assert!(sniper.next_request(&req, &positions).is_none());
    }

    #[test]
    fn sniper_one_position_multiple_payloads() {
        let req = make_request("http://target.com/?id=[*]");
        let positions = find_payload_positions(&req);
        let mut sniper = SniperMode::new(vec!["a".into(), "b".into(), "c".into()]);

        let r1 = sniper.next_request(&req, &positions).unwrap();
        assert!(r1.url.as_str().contains("id=a"));
        let r2 = sniper.next_request(&req, &positions).unwrap();
        assert!(r2.url.as_str().contains("id=b"));
        let r3 = sniper.next_request(&req, &positions).unwrap();
        assert!(r3.url.as_str().contains("id=c"));
        assert!(sniper.next_request(&req, &positions).is_none());
    }

    #[test]
    fn sniper_two_positions() {
        let req = make_request("http://target.com/[*]/view?x=[*]");
        let positions = find_payload_positions(&req);
        let mut sniper = SniperMode::new(vec!["a".into(), "b".into(), "c".into()]);

        // Position 0 gets "a"
        let r1 = sniper.next_request(&req, &positions).unwrap();
        assert!(r1.url.as_str().contains("/a/view"));
        assert!(r1.url.as_str().contains("x=[*]"));
        // Position 0 gets "b"
        let r2 = sniper.next_request(&req, &positions).unwrap();
        assert!(r2.url.as_str().contains("/b/view"));
        // Position 0 gets "c"
        let r3 = sniper.next_request(&req, &positions).unwrap();
        assert!(r3.url.as_str().contains("/c/view"));
        // Position 1 gets "a"
        let r4 = sniper.next_request(&req, &positions).unwrap();
        assert!(r4.url.as_str().contains("x=a"));
    }

    #[test]
    fn sniper_empty_payloads() {
        let req = make_request("http://target.com/?id=[*]");
        let positions = find_payload_positions(&req);
        let mut sniper = SniperMode::new(vec![]);
        assert!(sniper.next_request(&req, &positions).is_none());
    }

    #[test]
    fn sniper_total_requests() {
        let sniper = SniperMode::new(vec!["a".into(), "b".into(), "c".into()]);
        assert_eq!(sniper.total_requests(), 3);
    }

    // ── BATTERING RAM ─────────────────────────────────────────────

    #[test]
    fn battering_ram_same_payload_all_positions() {
        let mut req = make_request("http://target.com/[*]");
        req.headers.insert("X-Token".into(), "[*]".into());
        let positions = find_payload_positions(&req);
        let mut br = BatteringRamMode::new(vec!["INJECT".into()]);

        let r1 = br.next_request(&req, &positions).unwrap();
        assert!(r1.url.as_str().contains("/INJECT"));
        assert_eq!(r1.headers.get("X-Token").unwrap(), "INJECT");
    }

    #[test]
    fn battering_ram_iteration() {
        let req = make_request("http://target.com/?q=[*]");
        let positions = find_payload_positions(&req);
        let mut br = BatteringRamMode::new(vec!["x".into(), "y".into()]);

        let r1 = br.next_request(&req, &positions).unwrap();
        assert!(r1.url.as_str().contains("q=x"));
        let r2 = br.next_request(&req, &positions).unwrap();
        assert!(r2.url.as_str().contains("q=y"));
        assert!(br.next_request(&req, &positions).is_none());
    }

    #[test]
    fn battering_ram_total_requests() {
        let br = BatteringRamMode::new(vec!["a".into(), "b".into()]);
        assert_eq!(br.total_requests(), 2);
    }

    // ── PITCHFORK ─────────────────────────────────────────────────

    #[test]
    fn pitchfork_zip_mode() {
        let req = make_request("http://target.com/?user=[*]&id=[*]");
        let positions = find_payload_positions(&req);
        let mut pf = PitchforkMode::new(vec![
            vec!["admin".into(), "user".into()],
            vec!["1".into(), "2".into()],
        ]);

        let r1 = pf.next_request(&req, &positions).unwrap();
        assert!(r1.url.as_str().contains("user=admin"));
        assert!(r1.url.as_str().contains("id=1"));

        let r2 = pf.next_request(&req, &positions).unwrap();
        assert!(r2.url.as_str().contains("user=user"));
        assert!(r2.url.as_str().contains("id=2"));

        assert!(pf.next_request(&req, &positions).is_none());
    }

    #[test]
    fn pitchfork_shortest_set_limits() {
        let req = make_request("http://target.com/?a=[*]&b=[*]");
        let positions = find_payload_positions(&req);
        let mut pf = PitchforkMode::new(vec![
            vec!["1".into(), "2".into(), "3".into()],
            vec!["x".into()],
        ]);

        let r1 = pf.next_request(&req, &positions).unwrap();
        assert!(r1.url.as_str().contains("a=1"));
        assert!(r1.url.as_str().contains("b=x"));
        assert!(pf.next_request(&req, &positions).is_none());
    }

    #[test]
    fn pitchfork_total_requests() {
        let pf = PitchforkMode::new(vec![
            vec!["a".into(), "b".into(), "c".into()],
            vec!["1".into(), "2".into()],
        ]);
        assert_eq!(pf.total_requests(), 2);
    }

    // ── CLUSTER BOMB ──────────────────────────────────────────────

    #[test]
    fn cluster_bomb_cartesian_product() {
        let req = make_request("http://target.com/?a=[*]&b=[*]");
        let positions = find_payload_positions(&req);
        let mut cb = ClusterBombMode::new(vec![vec!["1".into(), "2".into()], vec!["x".into()]]);

        let r1 = cb.next_request(&req, &positions).unwrap();
        assert!(r1.url.as_str().contains("a=1"));
        assert!(r1.url.as_str().contains("b=x"));

        let r2 = cb.next_request(&req, &positions).unwrap();
        assert!(r2.url.as_str().contains("a=2"));
        assert!(r2.url.as_str().contains("b=x"));

        assert!(cb.next_request(&req, &positions).is_none());
    }

    #[test]
    fn cluster_bomb_2x2() {
        let req = make_request("http://target.com/?a=[*]&b=[*]");
        let positions = find_payload_positions(&req);
        let mut cb = ClusterBombMode::new(vec![
            vec!["1".into(), "2".into()],
            vec!["x".into(), "y".into()],
        ]);

        let mut count = 0;
        while let Some(_r) = cb.next_request(&req, &positions) {
            count += 1;
        }
        assert_eq!(count, 4);
    }

    #[test]
    fn cluster_bomb_3x2x1() {
        let req = make_request("http://target.com/?a=[*]&b=[*]&c=[*]");
        let positions = find_payload_positions(&req);
        let mut cb = ClusterBombMode::new(vec![
            vec!["1".into(), "2".into(), "3".into()],
            vec!["x".into(), "y".into()],
            vec!["z".into()],
        ]);

        let mut count = 0;
        while let Some(_r) = cb.next_request(&req, &positions) {
            count += 1;
        }
        assert_eq!(count, 6);
    }

    #[test]
    fn cluster_bomb_total_requests() {
        let cb = ClusterBombMode::new(vec![
            vec!["a".into(), "b".into()],
            vec!["1".into(), "2".into(), "3".into()],
        ]);
        assert_eq!(cb.total_requests(), 6);
    }

    #[test]
    fn cluster_bomb_empty_sets() {
        let req = make_request("http://target.com/?id=[*]");
        let positions = find_payload_positions(&req);
        let mut cb = ClusterBombMode::new(vec![]);
        assert!(cb.next_request(&req, &positions).is_none());
    }
}
