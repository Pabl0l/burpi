use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

use super::OoastCallback;

/// Minimal DNS server that resolves `<token>.base_domain` → configured IP.
/// Returns A records pointing to `callback_ip` for any subdomain under `base_domain`.
pub struct DnsServer {
    listen_addr: SocketAddr,
    callback_ip: String,
    base_domain: String,
    callback_tx: tokio::sync::mpsc::UnboundedSender<OoastCallback>,
}

impl DnsServer {
    pub fn new(
        listen_addr: SocketAddr,
        callback_ip: String,
        base_domain: String,
        callback_tx: tokio::sync::mpsc::UnboundedSender<OoastCallback>,
    ) -> Self {
        Self {
            listen_addr,
            callback_ip,
            base_domain,
            callback_tx,
        }
    }

    pub async fn run(self) -> Result<(), String> {
        let socket = UdpSocket::bind(self.listen_addr)
            .await
            .map_err(|e| format!("Failed to bind DNS server on {}: {}", self.listen_addr, e))?;

        info!("OOAST DNS server listening on {}", self.listen_addr);

        let mut buf = vec![0u8; 512];

        loop {
            let (len, src) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    warn!("DNS recv error: {}", e);
                    continue;
                }
            };

            let query = &buf[..len];

            if let Some(response) = self.handle_query(query, src) {
                if let Err(e) = socket.send_to(&response, src).await {
                    warn!("DNS send error: {}", e);
                }
            }
        }
    }

    fn handle_query(&self, query: &[u8], src: SocketAddr) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }

        // Parse header
        let id = u16::from_be_bytes([query[0], query[1]]);
        let flags = u16::from_be_bytes([query[2], query[3]]);
        let _qdcount = u16::from_be_bytes([query[4], query[5]]);

        // Only handle standard queries (QR=0, Opcode=0)
        if flags & 0x8000 != 0 {
            return None;
        }

        // Parse question
        let (qname, qname_end) = parse_qname(query, 12)?;
        if qname_end + 4 > query.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([query[qname_end], query[qname_end + 1]]);
        let _qclass = u16::from_be_bytes([query[qname_end + 2], query[qname_end + 3]]);

        // Check if this query is for our base domain
        let suffix = format!(".{}", self.base_domain);
        let is_our_domain = qname == self.base_domain || qname.ends_with(&suffix);

        debug!(
            "DNS query: {} (type={}) our={}",
            qname, qtype, is_our_domain
        );

        // Record callback for any query to our domain
        if is_our_domain {
            // Extract token from the query name
            let token = self.extract_token_from_qname(&qname);
            if let Some(token) = token {
                let cb = OoastCallback {
                    token,
                    protocol: "dns".to_string(),
                    remote_ip: src,
                    request_data: None,
                    dns_record_type: Some(dns_type_name(qtype)),
                    dns_query_name: Some(qname.clone()),
                    timestamp: chrono::Utc::now(),
                };
                let _ = self.callback_tx.send(cb);
            }
        }

        // Build response
        let mut response = Vec::with_capacity(512);

        // Header: ID, flags (response), QDCOUNT=1, ANCOUNT=1 (or 0 if not ours), NSCOUNT=0, ARCOUNT=0
        response.extend_from_slice(&id.to_be_bytes());
        if is_our_domain {
            // QR=1, Opcode=0, AA=1, TC=0, RD=1, RA=1, RCODE=0 (NOERROR)
            response.extend_from_slice(&0x8580u16.to_be_bytes());
        } else {
            // QR=1, RCODE=3 (NXDOMAIN)
            response.extend_from_slice(&0x8583u16.to_be_bytes());
        }
        response.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        if is_our_domain && (qtype == 1 || qtype == 28) {
            // ANCOUNT = 1 for A/AAAA queries
            response.extend_from_slice(&1u16.to_be_bytes());
        } else {
            response.extend_from_slice(&0u16.to_be_bytes());
        }
        response.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        response.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

        // Question section (echo back)
        response.extend_from_slice(&query[12..=qname_end + 3]);

        // Answer section (only for A/AAAA queries to our domain)
        if is_our_domain && qtype == 1 {
            // Name: pointer to offset 12
            response.extend_from_slice(&0xC00Cu16.to_be_bytes());
            // Type: A (1)
            response.extend_from_slice(&1u16.to_be_bytes());
            // Class: IN (1)
            response.extend_from_slice(&1u16.to_be_bytes());
            // TTL: 60 seconds
            response.extend_from_slice(&60u32.to_be_bytes());
            // RDLENGTH: 4 (IPv4)
            response.extend_from_slice(&4u16.to_be_bytes());
            // RDATA: callback IP
            if let Ok(ip) = self.callback_ip.parse::<std::net::Ipv4Addr>() {
                response.extend_from_slice(&ip.octets());
            }
        } else if is_our_domain && qtype == 28 {
            // AAAA record
            response.extend_from_slice(&0xC00Cu16.to_be_bytes());
            response.extend_from_slice(&28u16.to_be_bytes()); // AAAA
            response.extend_from_slice(&1u16.to_be_bytes()); // IN
            response.extend_from_slice(&60u32.to_be_bytes()); // TTL
            response.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH
            if let Ok(ip) = self.callback_ip.parse::<std::net::Ipv6Addr>() {
                response.extend_from_slice(&ip.octets());
            }
        }

        Some(response)
    }

    fn extract_token_from_qname(&self, qname: &str) -> Option<String> {
        let suffix = format!(".{}", self.base_domain);
        if let Some(rest) = qname.strip_suffix(&suffix) {
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
        None
    }
}

/// Parse a DNS qname from a packet, returning (decoded_name, end_offset).
fn parse_qname(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut parts = Vec::new();
    let mut pos = start;

    loop {
        if pos >= packet.len() {
            return None;
        }

        let len = packet[pos] as usize;

        if len == 0 {
            pos += 1;
            break;
        }

        // Check for compression pointer (top 2 bits set)
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= packet.len() {
                return None;
            }
            let pointer = u16::from_be_bytes([packet[pos], packet[pos + 1]]) & 0x3FFF;
            pos += 2;

            // Follow pointer to get the rest
            if let Some((rest, _)) = parse_qname(packet, pointer as usize) {
                if !parts.is_empty() {
                    parts.push(rest);
                } else {
                    return Some((rest, pos));
                }
            }
            return Some((parts.join("."), pos));
        }

        pos += 1;
        if pos + len > packet.len() {
            return None;
        }

        let label = std::str::from_utf8(&packet[pos..pos + len]).ok()?;
        parts.push(label.to_string());
        pos += len;
    }

    Some((parts.join("."), pos))
}

fn dns_type_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        6 => "SOA".to_string(),
        12 => "PTR".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        _ => format!("TYPE{}", qtype),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_qname_simple() {
        let mut packet = Vec::new();
        // "example.com\0"
        packet.extend_from_slice(&[7]);
        packet.extend_from_slice(b"example");
        packet.extend_from_slice(&[3]);
        packet.extend_from_slice(b"com");
        packet.extend_from_slice(&[0]);

        let (name, end) = parse_qname(&packet, 0).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(end, 13);
    }

    #[test]
    fn parse_qname_with_pointer() {
        let mut packet = Vec::new();
        // Offset 0: pointer to offset 12
        packet.extend_from_slice(&[0xC0, 0x0C]);
        // Offset 2: some padding
        packet.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // Offset 12: "test.com\0"
        packet.extend_from_slice(&[4]);
        packet.extend_from_slice(b"test");
        packet.extend_from_slice(&[3]);
        packet.extend_from_slice(b"com");
        packet.extend_from_slice(&[0]);

        let (name, end) = parse_qname(&packet, 0).unwrap();
        assert_eq!(name, "test.com");
        assert_eq!(end, 2);
    }

    #[test]
    fn dns_type_name_mapping() {
        assert_eq!(dns_type_name(1), "A");
        assert_eq!(dns_type_name(28), "AAAA");
        assert_eq!(dns_type_name(16), "TXT");
        assert_eq!(dns_type_name(999), "TYPE999");
    }

    #[test]
    fn extract_token_from_qname_valid() {
        let cb_tx = tokio::sync::mpsc::unbounded_channel();
        let server = DnsServer::new(
            "127.0.0.1:5354".parse().unwrap(),
            "127.0.0.1".to_string(),
            "oast.burpi.local".to_string(),
            cb_tx.0,
        );
        assert_eq!(
            server.extract_token_from_qname("abc123def4567890.oast.burpi.local"),
            Some("abc123def4567890".to_string())
        );
    }

    #[test]
    fn extract_token_from_qname_wrong_domain() {
        let cb_tx = tokio::sync::mpsc::unbounded_channel();
        let server = DnsServer::new(
            "127.0.0.1:5354".parse().unwrap(),
            "127.0.0.1".to_string(),
            "oast.burpi.local".to_string(),
            cb_tx.0,
        );
        assert_eq!(server.extract_token_from_qname("abc123.evil.com"), None);
    }

    #[test]
    fn extract_token_from_qname_base_domain_only() {
        let cb_tx = tokio::sync::mpsc::unbounded_channel();
        let server = DnsServer::new(
            "127.0.0.1:5354".parse().unwrap(),
            "127.0.0.1".to_string(),
            "oast.burpi.local".to_string(),
            cb_tx.0,
        );
        assert_eq!(server.extract_token_from_qname("oast.burpi.local"), None);
    }
}
