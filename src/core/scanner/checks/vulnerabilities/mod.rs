//! Vulnerability detector modules.
//!
//! This module contains all individual vulnerability detectors.
//! Each detector implements the `VulnerabilityCheck` trait and
//! is responsible for detecting a specific type of vulnerability.

pub mod cmd_inj;
pub mod cookie_security;
pub mod cors;
pub mod csrf;
pub mod dom_intruder;
pub mod endpoints;
pub mod headers;
pub mod info_disc;
pub mod method_tamper;
pub mod nuclei;
pub mod path_traversal;
pub mod redirect;
pub mod sqli;
pub mod ssrf;
pub mod xss;

// Re-export all detector types for easy access
pub use cmd_inj::CommandInjectionCheck;
pub use cookie_security::CookieSecurityCheck;
pub use cors::CorsCheck;
pub use csrf::CsrfCheck;
pub use dom_intruder::DomIntruderCheck;
pub use endpoints::EndpointDiscoveryCheck;
pub use headers::SecurityHeadersCheck;
pub use info_disc::InfoDisclosureCheck;
pub use method_tamper::MethodTamperCheck;
pub use nuclei::NucleiCheck;
pub use path_traversal::PathTraversalCheck;
pub use redirect::OpenRedirectCheck;
pub use sqli::{DatabaseType, SqlInjectionCheck, SqliPayload};
pub use ssrf::SsrfCheck;
pub use xss::XssCheck;
