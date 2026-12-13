use reqwest::Client;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct PassiveDiscoveryResult {
    /// Map of normalized hostname -> set of passive sources that reported it (e.g. "crt.sh", "otx")
    pub host_sources: HashMap<String, Vec<String>>,
    /// Per-source summary lines for pipeline trace
    pub source_logs: Vec<String>,
}

/// Queries multiple unauthenticated public OSINT / Certificate Transparency / Passive DNS
/// endpoints concurrently, inspired by BBOT, EnumRust, Subscan, and CVE Intel.
pub async fn query_passive_sources(domain: &str) -> PassiveDiscoveryResult {
    let client = Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("rust-easm-workbench/0.3")
        .build()
        .unwrap_or_else(|_| Client::new());

    let (crt, certspotter, hackertarget, otx, anubis, wayback) = tokio::join!(
        fetch_crtsh(&client, domain),
        fetch_certspotter(&client, domain),
        fetch_hackertarget(&client, domain),
        fetch_alienvault_otx(&client, domain),
        fetch_anubis(&client, domain),
        fetch_wayback(&client, domain),
    );

    let sources: Vec<(&str, Result<HashSet<String>, String>)> = vec![
        ("crt.sh", crt),
        ("certspotter", certspotter),
        ("hackertarget", hackertarget),
        ("alienvault_otx", otx),
        ("anubis", anubis),
        ("wayback", wayback),
    ];

    let mut host_sources: HashMap<String, Vec<String>> = HashMap::new();
    let mut source_logs = Vec::new();

    for (name, res) in sources {
        match res {
            Ok(hosts) => {
                source_logs.push(format!("[passive:{name}] found {} subdomains", hosts.len()));
                for host in hosts {
                    host_sources
                        .entry(host)
                        .or_default()
                        .push(name.to_string());
                }
            }
            Err(err) => {
                source_logs.push(format!("[passive:{name}] unavailable ({err})"));
            }
        }
    }

    PassiveDiscoveryResult {
        host_sources,
        source_logs,
    }
}

fn normalize_candidate(raw: &str, root_domain: &str) -> Option<String> {
    let mut s = raw.trim().to_lowercase();
    if let Some(stripped) = s.strip_prefix("*.") {
        s = stripped.to_string();
    }
    let s = s.trim_end_matches('.').to_string();
    if s.is_empty() || s.contains('*') || s.contains(' ') || s.contains('@') {
        return None;
    }
    if s == root_domain || s.ends_with(&format!(".{root_domain}")) {
        Some(s)
    } else {
        None
    }
}

#[derive(Deserialize)]
struct CrtShEntry {
    name_value: Option<String>,
    common_name: Option<String>,
}

async fn fetch_crtsh(client: &Client, domain: &str) -> Result<HashSet<String>, String> {
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let entries: Vec<CrtShEntry> = resp.json().await.map_err(|e| e.to_string())?;
    let mut out = HashSet::new();
    for entry in entries {
        if let Some(nv) = entry.name_value {
            for line in nv.lines() {
                if let Some(h) = normalize_candidate(line, domain) {
                    out.insert(h);
                }
            }
        }
        if let Some(cn) = entry.common_name {
            if let Some(h) = normalize_candidate(&cn, domain) {
                out.insert(h);
            }
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
struct CertSpotterEntry {
    dns_names: Option<Vec<String>>,
}

async fn fetch_certspotter(client: &Client, domain: &str) -> Result<HashSet<String>, String> {
    let url = format!(
        "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
    );
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let entries: Vec<CertSpotterEntry> = resp.json().await.map_err(|e| e.to_string())?;
    let mut out = HashSet::new();
    for entry in entries {
        if let Some(names) = entry.dns_names {
            for name in names {
                if let Some(h) = normalize_candidate(&name, domain) {
                    out.insert(h);
                }
            }
        }
    }
    Ok(out)
}

async fn fetch_hackertarget(client: &Client, domain: &str) -> Result<HashSet<String>, String> {
    let url = format!("https://api.hackertarget.com/hostsearch/?q={domain}");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let text = resp.text().await.map_err(|e| e.to_string())?;
    if text.starts_with("error") || text.contains("API count exceeded") {
        return Err("rate-limited".to_string());
    }
    let mut out = HashSet::new();
    for line in text.lines() {
        if let Some((host, _ip)) = line.split_once(',') {
            if let Some(h) = normalize_candidate(host, domain) {
                out.insert(h);
            }
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
struct OtxResponse {
    passive_dns: Option<Vec<OtxRecord>>,
}

#[derive(Deserialize)]
struct OtxRecord {
    hostname: Option<String>,
}

async fn fetch_alienvault_otx(client: &Client, domain: &str) -> Result<HashSet<String>, String> {
    let url = format!("https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let parsed: OtxResponse = resp.json().await.map_err(|e| e.to_string())?;
    let mut out = HashSet::new();
    if let Some(records) = parsed.passive_dns {
        for rec in records {
            if let Some(host) = rec.hostname {
                if let Some(h) = normalize_candidate(&host, domain) {
                    out.insert(h);
                }
            }
        }
    }
    Ok(out)
}

async fn fetch_anubis(client: &Client, domain: &str) -> Result<HashSet<String>, String> {
    let url = format!("https://jldc.me/anubis/subdomains/{domain}");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let hosts: Vec<String> = resp.json().await.map_err(|e| e.to_string())?;
    let mut out = HashSet::new();
    for host in hosts {
        if let Some(h) = normalize_candidate(&host, domain) {
            out.insert(h);
        }
    }
    Ok(out)
}

async fn fetch_wayback(client: &Client, domain: &str) -> Result<HashSet<String>, String> {
    let url = format!(
        "https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=500"
    );
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let rows: Vec<Vec<String>> = resp.json().await.map_err(|e| e.to_string())?;
    let mut out = HashSet::new();
    for row in rows.into_iter().skip(1) {
        if let Some(raw_url) = row.first() {
            let without_scheme = raw_url
                .split_once("://")
                .map(|(_, rest)| rest)
                .unwrap_or(raw_url);
            let host_port = without_scheme.split('/').next().unwrap_or("");
            let host = host_port.split(':').next().unwrap_or("");
            if let Some(h) = normalize_candidate(host, domain) {
                out.insert(h);
            }
        }
    }
    Ok(out)
}
