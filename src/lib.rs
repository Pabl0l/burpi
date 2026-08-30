//! # Burpi
//!
//! Open-source CLI web security testing toolkit.
//!
//! Burpi es una herramienta completa para testing de seguridad web que incluye:
//! - **Proxy MITM**: Interceptación de tráfico HTTP/HTTPS con generación dinámica de certs
//! - **Repeater**: Reenvío manual de requests modificados
//! - **Intruder**: Fuzzing automatizado con múltiples modos de ataque
//! - **Scanner**: Escaneo automático de vulnerabilidades (XSS, SQLi, etc.)
//! - **Decoder**: Encoding/Decoding en múltiples formatos
//! - **Reporter**: Generación de reportes en HTML, Markdown, JSON
//!
//! ## Arquitectura
//!
//! ```text
//! CLI (clap) → Commands → Core Engine → Shared Layer (types, storage, TLS)
//! ```

pub mod cli;
pub mod commands;
pub mod core;
pub mod output;
pub mod shared;

// Re-exports públicos para uso externo
pub use shared::config::BurpConfig;
pub use shared::error::{BurpError, BurpResult};
