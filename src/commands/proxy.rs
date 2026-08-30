use crate::cli::proxy::ProxyArgs;
use crate::core::proxy::cert_installer;
use crate::core::proxy::handler::ConnectionHandler;
use crate::core::proxy::mitm::MitmEngine;
use crate::shared::error::BurpResult;
use crate::shared::scope::Scope;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{debug, error, info, warn};

pub async fn execute(args: ProxyArgs) -> BurpResult<()> {
    let addr: SocketAddr = format!("{}:{}", args.listen, args.port)
        .parse()
        .map_err(|e| {
            crate::shared::error::BurpError::InvalidInput(format!("Invalid address: {e}"))
        })?;

    // Initialize MITM engine
    info!("Generating CA certificate...");
    let mitm = Arc::new(MitmEngine::new()?);

    // Save CA cert to ~/.burpi/
    let ca_dir = dirs::home_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join(".burpi");
    std::fs::create_dir_all(&ca_dir)?;
    let ca_path = ca_dir.join("ca-cert.pem");
    mitm.save_ca_cert(&ca_path)?;
    info!("CA certificate saved to: {}", ca_path.display());

    // Generate install scripts
    let bash_script = cert_installer::generate_install_script(&ca_path)?;
    let install_path = ca_dir.join("install-cert.sh");
    std::fs::write(&install_path, bash_script)?;
    info!("Install script saved to: {}", install_path.display());

    let ps_script = cert_installer::generate_powershell_script(&ca_path)?;
    let ps_path = ca_dir.join("install-cert.ps1");
    std::fs::write(&ps_path, ps_script)?;

    // Create handler
    let scope = Scope::empty(); // Everything in scope for now
    let _handler = Arc::new(ConnectionHandler::new(scope));

    // Start TCP listener
    let listener = TcpListener::bind(addr).await?;
    info!("Burpi Proxy listening on {addr}");
    info!("Install CA cert: bash {}", install_path.display());

    loop {
        match listener.accept().await {
            Ok((stream, peer_addr)) => {
                debug!("New connection from {peer_addr}");
                let mitm = Arc::clone(&mitm);
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, peer_addr, mitm).await {
                        warn!("Connection error from {peer_addr}: {e}");
                    }
                });
            }
            Err(e) => {
                error!("Accept error: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle_connection(
    stream: tokio::net::TcpStream,
    peer_addr: SocketAddr,
    mitm: Arc<MitmEngine>,
) -> BurpResult<()> {
    let mut buf = [0u8; 1];
    stream.peek(&mut buf).await?;

    if buf[0] == b'C' {
        // CONNECT method (HTTPS)
        handle_connect(stream, peer_addr, mitm).await
    } else {
        // Plain HTTP
        handle_http(stream, peer_addr).await
    }
}

async fn handle_connect(
    mut client_stream: tokio::net::TcpStream,
    peer_addr: SocketAddr,
    mitm: Arc<MitmEngine>,
) -> BurpResult<()> {
    let mut buf = vec![0u8; 4096];
    let n = client_stream.read(&mut buf).await?;
    let request = String::from_utf8_lossy(&buf[..n]);

    let first_line = request.lines().next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(crate::shared::error::BurpError::HttpParse(
            "Invalid CONNECT request".into(),
        ));
    }

    let target_host = parts[1];
    let hostname = target_host.split(':').next().unwrap_or(target_host);

    debug!("[{peer_addr}] CONNECT to {target_host}");

    client_stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    // Get or generate TLS config for this hostname
    let server_config = mitm.get_or_generate_server_config(hostname)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config);

    let tls_stream = acceptor.accept(client_stream).await.map_err(|e| {
        crate::shared::error::BurpError::Tls(format!("TLS handshake failed for {hostname}: {e}"))
    })?;

    info!("[{peer_addr}] HTTPS intercepted: {hostname}");

    // For now, just drain the decrypted stream (full handler in future iteration)
    let (_client_read, _client_write) = tokio::io::split(tls_stream);
    // TODO: Parse HTTP requests from decrypted stream and forward upstream

    Ok(())
}

async fn handle_http(mut stream: tokio::net::TcpStream, peer_addr: SocketAddr) -> BurpResult<()> {
    let mut buf = vec![0u8; 65535];
    let n = stream.read(&mut buf).await?;
    let request = String::from_utf8_lossy(&buf[..n]);

    let first_line = request.lines().next().unwrap_or("");
    info!("[{peer_addr}] {first_line}");

    // TODO: Parse request, forward upstream, return response

    Ok(())
}
