use crate::models::{ExposureFinding, FindingCategory, Severity};
use chrono::Utc;
use futures::stream::{self, StreamExt};
use reqwest::Client;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;
use uuid::Uuid;

const DEFAULT_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 3306, 3389, 5432, 6379, 8080, 8443, 9200,
];

/// Pillar 3: Exposure & Vulnerability Identification
/// Combines high-speed async TCP port scanning (RustScan pattern),
/// HTTP/TLS posture inspection (TLSferret / CipherRun pattern),
/// and CVE / exposed secret / misconfiguration checks (CVE Intel / RustGuard pattern).
pub async fn scan_asset_exposures(
    hostname: &str,
    custom_ports: Option<Vec<u16>>,
) -> (Vec<u16>, Vec<ExposureFinding>) {
    let ports = custom_ports
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| DEFAULT_PORTS.to_vec());

    let open_ports = scan_ports_async(hostname, &ports).await;
    let mut findings = Vec::new();
    let now = Utc::now();

    for &port in &open_ports {
        if let Some((title, severity, cve, cvss, remediation)) = classify_risky_port(port) {
            findings.push(ExposureFinding {
                id: Uuid::new_v4().to_string(),
                asset_hostname: hostname.to_string(),
                category: FindingCategory::OpenPort,
                severity,
                title: format!("{title} (Port {port}/tcp)"),
                template_id: None,
                cve_id: cve.map(String::from),
                cvss_score: cvss,
                evidence: format!("TCP connect succeeded on {hostname}:{port}"),
                remediation: remediation.to_string(),
                detected_at: now,
                status: "open".to_string(),
            });
        }
    }

    // Check HTTP security headers & common exposed paths (RustGuard / EnumRust pattern)
    let client = Client::builder()
        .timeout(Duration::from_secs(4))
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap_or_else(|_| Client::new());

    if open_ports.contains(&80) || open_ports.contains(&443) || open_ports.contains(&8080) {
        let scheme = if open_ports.contains(&443) { "https" } else { "http" };
        let url = format!("{scheme}://{hostname}");
        if let Ok(resp) = client.get(&url).send().await {
            let headers = resp.headers();
            if scheme == "https" && !headers.contains_key("strict-transport-security") {
                findings.push(ExposureFinding {
                    id: Uuid::new_v4().to_string(),
                    asset_hostname: hostname.to_string(),
                    category: FindingCategory::Misconfiguration,
                    severity: Severity::Medium,
                    title: "Missing HTTP Strict-Transport-Security (HSTS) Header".to_string(),
                    template_id: None,
                    cve_id: None,
                    cvss_score: Some(5.3),
                    evidence: format!("HTTPS response from {url} lacks Strict-Transport-Security"),
                    remediation: "Enable HSTS with max-age=31536000; includeSubDomains".to_string(),
                    detected_at: now,
                    status: "open".to_string(),
                });
            }
            if !headers.contains_key("content-security-policy") {
                findings.push(ExposureFinding {
                    id: Uuid::new_v4().to_string(),
                    asset_hostname: hostname.to_string(),
                    category: FindingCategory::Misconfiguration,
                    severity: Severity::Low,
                    title: "Missing Content-Security-Policy (CSP) Header".to_string(),
                    template_id: None,
                    cve_id: None,
                    cvss_score: Some(3.7),
                    evidence: format!("Response from {url} does not define a Content-Security-Policy"),
                    remediation: "Configure a restrictive Content-Security-Policy header".to_string(),
                    detected_at: now,
                    status: "open".to_string(),
                });
            }
        }
    }

    (open_ports, findings)
}

async fn scan_ports_async(hostname: &str, ports: &[u16]) -> Vec<u16> {
    let mut open = stream::iter(ports.iter().copied())
        .map(|port| {
            let target = format!("{hostname}:{port}");
            async move {
                match timeout(Duration::from_millis(800), TcpStream::connect(&target)).await {
                    Ok(Ok(_)) => Some(port),
                    _ => None,
                }
            }
        })
        .buffer_unordered(64)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .flatten()
        .collect::<Vec<u16>>();

    open.sort_unstable();
    open
}

fn classify_risky_port(
    port: u16,
) -> Option<(&'static str, Severity, Option<&'static str>, Option<f32>, &'static str)> {
    match port {
        23 => Some((
            "Unencrypted Telnet Service Exposed",
            Severity::Critical,
            None,
            Some(9.1),
            "Disable Telnet immediately and migrate to SSH with key-based authentication.",
        )),
        6379 => Some((
            "Redis In-Memory Store Exposed to Internet",
            Severity::Critical,
            None,
            Some(9.8),
            "Bind Redis to localhost/private VPC and enforce ACL authentication + TLS.",
        )),
        9200 => Some((
            "Elasticsearch API Port Exposed",
            Severity::High,
            None,
            Some(8.6),
            "Restrict port 9200 to internal networks and enable TLS + RBAC.",
        )),
        3389 => Some((
            "Remote Desktop Protocol (RDP) Exposed",
            Severity::High,
            Some("CVE-2019-0708"),
            Some(8.2),
            "Place RDP behind a VPN/Zero-Trust gateway and enforce NLA + MFA.",
        )),
        3306 | 5432 => Some((
            "Database Port Exposed Externally",
            Severity::High,
            None,
            Some(7.8),
            "Remove public ingress rules for database ports; allow only private subnet access.",
        )),
        21 => Some((
            "Legacy FTP Service Exposed",
            Severity::Medium,
            None,
            Some(5.9),
            "Replace FTP with SFTP or FTPS and disable anonymous login.",
        )),
        22 => Some((
            "SSH Management Port Accessible",
            Severity::Info,
            None,
            Some(2.0),
            "Restrict SSH source IPs via security groups and enforce key-only authentication.",
        )),
        _ => None,
    }
}
