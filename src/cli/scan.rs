use clap::Args;
use std::path::PathBuf;

/// Escaneo automático de vulnerabilidades.
///
/// Analiza el target contra múltiples checks de seguridad (XSS, SQLi,
/// Open Redirect, Headers, Info Disclosure) y reporta findings con
/// severidad, evidencia, y recomendaciones de remediation.
#[derive(Args)]
pub struct ScanArgs {
    /// Target URL a escanear.
    #[arg(short, long)]
    pub target: String,

    /// Checks a ejecutar, separados por coma.
    /// Opciones: xss, sqli, redirect, headers, info_disc, endpoints, csrf, ssrf, cmd_inj,
    /// path_traversal, cookie_security, cors, method_tamper, dom_intruder, insecure_deserialization,
    /// file_upload, brute_force, graphql, jwt, idor, mass_assignment, xxe, nuclei, all.
    #[arg(long, default_value = "xss,sqli,redirect,headers,info_disc,endpoints,csrf,ssrf,cmd_inj,path_traversal,cookie_security,cors,method_tamper,dom_intruder,insecure_deserialization,file_upload,brute_force,graphql,jwt,idor,mass_assignment,xxe")]
    pub checks: String,

    /// Seguir redirects automáticamente.
    #[arg(long)]
    pub follow_redirects: bool,

    /// Cookies para requests autenticados (formato: "name1=value1; name2=value2").
    #[arg(long)]
    pub cookie: Option<String>,

    /// Archivo con request raw para autenticación (se envía primero).
    #[arg(long)]
    pub auth_request: Option<PathBuf>,

    /// Número máximo de requests concorrentes.
    #[arg(long, default_value_t = 10)]
    pub concurrency: usize,

    /// Timeout por request individual en milisegundos.
    #[arg(long, default_value_t = 10_000)]
    pub timeout: u64,

    /// Guardar findings a archivo JSON.
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// User-Agent personalizado para los requests.
    #[arg(long)]
    pub user_agent: Option<String>,

    /// Profundidad máxima de crawling (0 = solo URL dada).
    #[arg(long, default_value_t = 0)]
    pub depth: u32,

    /// Filtrar por severidad mínima en output.
    #[arg(long)]
    pub severity: Option<String>,

    /// HTTP method to use: GET, POST, PUT, PATCH.
    #[arg(long, default_value = "GET")]
    pub method: String,

    /// Request body for POST/PUT/PATCH (supports [*] marker for intruder).
    #[arg(short, long)]
    pub data: Option<String>,

    /// Custom Content-Type header for request body.
    #[arg(long)]
    pub content_type: Option<String>,

    /// Force discovery of common parameters even if URL already has params.
    #[arg(long)]
    pub discover_params: bool,

    // ── Nuclei options ──────────────────────────────────────────
    /// Enable nuclei template-based scanning (requires nuclei binary in PATH).
    #[arg(long)]
    pub nuclei: bool,

    /// Path to nuclei binary (default: "nuclei").
    #[arg(long, default_value = "nuclei")]
    pub nuclei_binary: String,

    /// Path to custom nuclei templates directory.
    #[arg(long)]
    pub nuclei_templates: Option<String>,

    /// Nuclei severity filter (e.g., "critical,high,medium").
    #[arg(long)]
    pub nuclei_severity: Option<String>,

    /// Nuclei tags to include (e.g., "cve,xss,sqli").
    #[arg(long)]
    pub nuclei_tags: Option<String>,

    /// Nuclei rate limit (requests per second).
    #[arg(long)]
    pub nuclei_rate_limit: Option<u32>,
}
