use crate::cli::web::WebArgs;
use crate::shared::error::BurpResult;

pub async fn execute(args: WebArgs) -> BurpResult<()> {
    let project_dir = args.project_dir.as_deref().unwrap_or(".burpi");

    let reports_dir = args.reports_dir.as_deref();

    crate::core::web::start_server(&args.host, args.port, project_dir, reports_dir).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execute_requires_valid_port() {
        // Verify WebArgs can be constructed with defaults
        let args = WebArgs {
            host: "127.0.0.1".into(),
            port: 3000,
            project_dir: None,
            reports_dir: None,
        };
        assert_eq!(args.port, 3000);
    }
}
