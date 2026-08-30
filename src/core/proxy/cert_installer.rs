use crate::shared::error::BurpResult;
use std::path::Path;

pub fn generate_install_script(ca_cert_path: &Path) -> BurpResult<String> {
    let script = format!(
        r#"#!/bin/bash
# Burpi CA Certificate Installer
# Run as root: sudo bash install-cert.sh

CERT_PATH="{}"
CERT_NAME="burpi-ca"

# Linux (Debian/Ubuntu)
if command -v update-ca-certificates &> /dev/null; then
    cp "$CERT_PATH" /usr/local/share/ca-certificates/${{CERT_NAME}}.crt
    update-ca-certificates
    echo "[+] CA certificate installed for system-wide trust"
fi

# Firefox
if command -v certutil &> /dev/null; then
    certutil -d sql:$HOME/.mozilla/firefox/*.default -A -t "C,," -n "Burpi CA" -i "$CERT_PATH"
    echo "[+] CA certificate installed for Firefox"
fi

echo "[*] Restart your browser for changes to take effect"
echo "[*] For curl: export CURL_CA_BUNDLE=$CERT_PATH"
"#,
        ca_cert_path.display()
    );

    Ok(script)
}

pub fn generate_powershell_script(ca_cert_path: &Path) -> BurpResult<String> {
    let escaped_path = ca_cert_path.display().to_string().replace('\\', "\\\\");
    let script = format!(
        r#"# Burpi CA Certificate Installer for Windows
$certPath = "{}"
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($certPath)
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root", "LocalMachine")
$store.Open("ReadWrite")
$store.Add($cert)
$store.Close()
Write-Host "[+] CA certificate installed to Trusted Root Certification Authorities"
"#,
        escaped_path
    );

    Ok(script)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_bash_script() {
        let path = Path::new("/home/user/.burpi/ca-cert.pem");
        let script = generate_install_script(path).unwrap();
        assert!(script.starts_with("#!/bin/bash"));
        assert!(script.contains("/home/user/.burpi/ca-cert.pem"));
        assert!(script.contains("update-ca-certificates"));
        assert!(script.contains("certutil"));
        assert!(script.contains("Burpi CA"));
    }

    #[test]
    fn generate_powershell_script_content() {
        let path = Path::new(r"C:\Users\test\.burpi\ca-cert.pem");
        let script = generate_powershell_script(path).unwrap();
        assert!(script.contains("$certPath"));
        assert!(script.contains("X509Certificate2"));
        assert!(script.contains("Trusted Root Certification Authorities"));
        assert!(script.contains("Burpi CA"));
        assert!(script.contains("C:\\\\Users\\\\test\\\\.burpi\\\\ca-cert.pem"));
    }

    #[test]
    fn bash_script_has_cert_path() {
        let path = Path::new("/etc/ssl/burpi.pem");
        let script = generate_install_script(path).unwrap();
        assert!(script.contains("CERT_PATH=\"/etc/ssl/burpi.pem\""));
    }

    #[test]
    fn powershell_script_has_cert_path() {
        let path = Path::new(r"D:\certs\burpi.pem");
        let script = generate_powershell_script(path).unwrap();
        assert!(script.contains("D:\\\\certs\\\\burpi.pem"));
    }

    #[test]
    fn bash_script_is_executable_format() {
        let path = Path::new("/tmp/ca.pem");
        let script = generate_install_script(path).unwrap();
        assert!(script.contains("#!/bin/bash"));
        assert!(script.contains("echo"));
    }

    #[test]
    fn powershell_script_installs_to_root_store() {
        let path = Path::new("/tmp/ca.pem");
        let script = generate_powershell_script(path).unwrap();
        assert!(script.contains("\"Root\""));
        assert!(script.contains("\"LocalMachine\""));
        assert!(script.contains("\"ReadWrite\""));
    }
}
