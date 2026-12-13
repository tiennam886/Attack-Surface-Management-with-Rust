use crate::models::{Asset, AssetType, DiscoveryMode, DnsRecords};
use crate::passive::query_passive_sources;
use chrono::Utc;
use futures::stream::{self, StreamExt};
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::TokioAsyncResolver;
use reqwest::Client;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;
use uuid::Uuid;

pub const DEFAULT_SUBDOMAINS: &[&str] = &[
    "www", "api", "app", "auth", "admin", "portal", "dev", "staging", "cdn", "mail", "vpn", "docs",
];

pub fn clean_domain_input(domain: &str) -> String {
    domain
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_lowercase()
}

pub fn is_private_or_loopback(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

/// Pillar 1: Asset Discovery & Inventory
/// Combines passive OSINT/CT queries (crt.sh, CertSpotter, HackerTarget, OTX, Anubis, Wayback),
/// async DNS resolution (Hickory DNS), worker-pool subdomain enumeration (Subscan pattern),
/// and HTTP probing / technology fingerprinting (EnumRust pattern).
pub async fn discover_domain_assets(
    domain: &str,
    custom_wordlist: Option<Vec<String>>,
    mode: DiscoveryMode,
) -> Vec<Asset> {
    let clean_domain = clean_domain_input(domain);
    if clean_domain.is_empty() {
        return Vec::new();
    }

    let resolver = TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default());
    let http_client = Client::builder()
        .timeout(Duration::from_secs(4))
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap_or_else(|_| Client::new());

    let mut candidate_sources: HashMap<String, Vec<String>> = HashMap::new();
    candidate_sources
        .entry(clean_domain.clone())
        .or_default()
        .push("seed".to_string());

    if matches!(mode, DiscoveryMode::Passive | DiscoveryMode::Hybrid) {
        let passive = query_passive_sources(&clean_domain).await;
        for (host, srcs) in passive.host_sources {
            let entry = candidate_sources.entry(host).or_default();
            for s in srcs {
                let tag = format!("passive:{s}");
                if !entry.contains(&tag) {
                    entry.push(tag);
                }
            }
        }
    }

    if matches!(mode, DiscoveryMode::Active | DiscoveryMode::Hybrid) {
        let prefixes: Vec<String> = custom_wordlist
            .filter(|w| !w.is_empty())
            .unwrap_or_else(|| DEFAULT_SUBDOMAINS.iter().map(|s| s.to_string()).collect());

        for prefix in prefixes {
            let p = prefix.trim().to_lowercase();
            if !p.is_empty() {
                let host = format!("{p}.{clean_domain}");
                let entry = candidate_sources.entry(host).or_default();
                if !entry.contains(&"wordlist".to_string()) {
                    entry.push("wordlist".to_string());
                }
            }
        }
    }

    let results = stream::iter(candidate_sources)
        .map(|(host, srcs)| {
            let resolver = resolver.clone();
            let client = http_client.clone();
            let root = clean_domain.clone();
            async move { probe_host(&resolver, &client, &host, &root, true, srcs).await }
        })
        .buffer_unordered(32)
        .collect::<Vec<_>>()
        .await;

    results.into_iter().flatten().collect()
}

pub async fn probe_host(
    resolver: &TokioAsyncResolver,
    client: &Client,
    hostname: &str,
    root_domain: &str,
    allow_private_ips: bool,
    discovery_sources: Vec<String>,
) -> Option<Asset> {
    let mut dns = DnsRecords::default();
    let mut ips = Vec::new();
    let mut saw_disallowed_private_ip = false;

    if let Ok(resp) = resolver.lookup_ip(hostname).await {
        for ip in resp.iter() {
            if !allow_private_ips && is_private_or_loopback(&ip) {
                saw_disallowed_private_ip = true;
                continue;
            }
            let ip_str = ip.to_string();
            if ip.is_ipv4() {
                dns.a.push(ip_str.clone());
            } else {
                dns.aaaa.push(ip_str.clone());
            }
            ips.push(ip_str);
        }
    }

    if saw_disallowed_private_ip && ips.is_empty() {
        return None;
    }

    if let Ok(cname_resp) = resolver.lookup(hostname, RecordType::CNAME).await {
        for rdata in cname_resp.iter() {
            dns.cname.push(rdata.to_string());
        }
    }

    if let Ok(txt_resp) = resolver.lookup(hostname, RecordType::TXT).await {
        for rdata in txt_resp.iter() {
            dns.txt.push(rdata.to_string());
        }
    }

    if ips.is_empty() && dns.cname.is_empty() {
        return None;
    }

    let (http_status, technologies) = probe_http(client, hostname).await;
    let mut open_ports = Vec::new();
    if http_status.is_some() {
        open_ports.push(443);
    }

    let asset_type = if hostname == root_domain {
        AssetType::Domain
    } else if hostname.starts_with("api.") || hostname.contains("api-") {
        AssetType::ApiEndpoint
    } else {
        AssetType::Subdomain
    };

    let now = Utc::now();
    Some(Asset {
        id: Uuid::new_v4().to_string(),
        hostname: hostname.to_string(),
        root_domain: root_domain.to_string(),
        asset_type,
        ip_addresses: ips,
        dns_records: dns,
        open_ports,
        http_status,
        technologies,
        tls: None,
        discovery_sources,
        active: true,
        first_seen: now,
        last_seen: now,
    })
}

async fn probe_http(client: &Client, hostname: &str) -> (Option<u16>, Vec<String>) {
    let mut techs = Vec::new();
    for scheme in ["https", "http"] {
        let url = format!("{scheme}://{hostname}");
        if let Ok(resp) = client.get(&url).send().await {
            let status = resp.status().as_u16();
            if let Some(server) = resp.headers().get("server").and_then(|v| v.to_str().ok()) {
                techs.push(format!("Server: {server}"));
            }
            if let Some(powered) = resp
                .headers()
                .get("x-powered-by")
                .and_then(|v| v.to_str().ok())
            {
                techs.push(format!("Powered-By: {powered}"));
            }
            if resp.headers().contains_key("cf-ray") {
                techs.push("Cloudflare WAF/CDN".to_string());
            }
            return (Some(status), techs);
        }
    }
    (None, techs)
}
