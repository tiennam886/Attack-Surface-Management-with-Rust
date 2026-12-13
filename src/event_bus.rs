use crate::discovery::{clean_domain_input, probe_host, DEFAULT_SUBDOMAINS};
use crate::exposure::scan_asset_exposures;
use crate::models::{
    Asset, DiscoveryMode, ExposureFinding, PipelineRunRecord, ScanPreset, ScopeConfig,
};
use crate::passive::{query_passive_sources, PassiveDiscoveryResult};
use chrono::Utc;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use regex::Regex;
use reqwest::Client;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Semaphore};
use uuid::Uuid;

#[derive(Debug)]
enum ScanEvent {
    DomainTarget {
        domain: String,
        depth: u8,
    },
    PassiveQueryCompleted {
        root_domain: String,
        result: PassiveDiscoveryResult,
        depth: u8,
    },
    CandidateHost {
        hostname: String,
        root_domain: String,
        sources: Vec<String>,
        depth: u8,
    },
    AssetDiscovered {
        asset: Asset,
        depth: u8,
    },
    ExposureCompleted {
        hostname: String,
        open_ports: Vec<u16>,
        findings: Vec<ExposureFinding>,
    },
    WorkerFinished,
}

pub struct PipelineOutput {
    pub assets: Vec<Asset>,
    pub findings: Vec<ExposureFinding>,
    pub record: PipelineRunRecord,
}

pub fn compile_blacklist(patterns: &[String]) -> Result<Vec<Regex>, String> {
    let mut compiled = Vec::with_capacity(patterns.len());
    for pat in patterns {
        let trimmed = pat.trim();
        if trimmed.is_empty() {
            continue;
        }
        let re = Regex::new(trimmed)
            .map_err(|e| format!("Invalid blacklist regex '{trimmed}': {e}"))?;
        compiled.push(re);
    }
    Ok(compiled)
}

fn is_blacklisted(hostname: &str, blacklist: &[Regex]) -> bool {
    blacklist.iter().any(|re| re.is_match(hostname))
}

/// Option B Core: BBOT-inspired Event-Driven Recursive Pipeline in Pure Rust
/// Uses `tokio::sync::mpsc::unbounded_channel` as an internal Event Bus, bounded by a
/// Semaphore worker pool, combining Passive OSINT/CT queries with Scan Presets,
/// Regex Blacklist, and private-IP scope enforcement.
pub async fn run_event_pipeline(
    target_domain: &str,
    preset: ScanPreset,
    discovery_mode: DiscoveryMode,
    custom_wordlist: Option<Vec<String>>,
    scope: &ScopeConfig,
) -> Result<PipelineOutput, String> {
    let started_at = Utc::now();
    let root_domain = clean_domain_input(target_domain);
    if root_domain.is_empty() {
        return Err("Target domain cannot be empty".to_string());
    }

    let blacklist = compile_blacklist(&scope.blacklist_patterns)?;
    let max_depth = scope.max_depth.clamp(1, 3);
    let allow_private = scope.allow_private_ips;

    let resolver = TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default());
    let http_client = Client::builder()
        .timeout(Duration::from_secs(4))
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap_or_else(|_| Client::new());

    let (tx, mut rx) = mpsc::unbounded_channel::<ScanEvent>();
    let semaphore = Arc::new(Semaphore::new(32));

    let mut seen_hosts: HashSet<String> = HashSet::new();
    let mut scanned_exposures: HashSet<String> = HashSet::new();
    let mut discovered_map: HashMap<String, Asset> = HashMap::new();
    let mut all_findings: Vec<ExposureFinding> = Vec::new();
    let mut trace: Vec<String> = Vec::new();
    let mut events_processed: usize = 0;
    let mut skipped_by_scope: usize = 0;
    let mut passive_subdomains_found: usize = 0;
    let mut active_workers: usize = 0;

    let prefixes: Vec<String> = custom_wordlist
        .filter(|w| !w.is_empty())
        .unwrap_or_else(|| DEFAULT_SUBDOMAINS.iter().map(|s| s.to_string()).collect());

    trace.push(format!(
        "[bus:init] target={root_domain} preset={preset:?} mode={discovery_mode:?} max_depth={max_depth} allow_private={allow_private}"
    ));

    tx.send(ScanEvent::DomainTarget {
        domain: root_domain.clone(),
        depth: 0,
    })
    .map_err(|e| format!("Failed to seed event bus: {e}"))?;

    while let Some(event) = rx.recv().await {
        match event {
            ScanEvent::DomainTarget { domain, depth } => {
                events_processed += 1;
                trace.push(format!("[event:domain_target] {domain} (depth={depth})"));

                // Always probe the target domain itself
                let _ = tx.send(ScanEvent::CandidateHost {
                    hostname: domain.clone(),
                    root_domain: root_domain.clone(),
                    sources: vec!["seed".to_string()],
                    depth,
                });

                if preset != ScanPreset::TlsExposure {
                    // Dispatch Passive OSINT / CT Log enumeration
                    if matches!(discovery_mode, DiscoveryMode::Passive | DiscoveryMode::Hybrid) {
                        let tx_w = tx.clone();
                        let query_domain = domain.clone();
                        let root_clone = root_domain.clone();
                        active_workers += 1;
                        trace.push(format!(
                            "[bus:dispatch] passive_osint -> {query_domain} (crt.sh, certspotter, hackertarget, otx, anubis, wayback)"
                        ));

                        tokio::spawn(async move {
                            let result = query_passive_sources(&query_domain).await;
                            let _ = tx_w.send(ScanEvent::PassiveQueryCompleted {
                                root_domain: root_clone,
                                result,
                                depth,
                            });
                            let _ = tx_w.send(ScanEvent::WorkerFinished);
                        });
                    }

                    // Dispatch Active wordlist brute-force candidates
                    if matches!(discovery_mode, DiscoveryMode::Active | DiscoveryMode::Hybrid) {
                        for prefix in &prefixes {
                            let p = prefix.trim().to_lowercase();
                            if !p.is_empty() {
                                let _ = tx.send(ScanEvent::CandidateHost {
                                    hostname: format!("{p}.{domain}"),
                                    root_domain: root_domain.clone(),
                                    sources: vec!["wordlist".to_string()],
                                    depth,
                                });
                            }
                        }
                    }
                }
            }

            ScanEvent::PassiveQueryCompleted {
                root_domain: root,
                result,
                depth,
            } => {
                events_processed += 1;
                for log_line in result.source_logs {
                    trace.push(log_line);
                }
                passive_subdomains_found += result.host_sources.len();
                trace.push(format!(
                    "[event:passive_completed] unique_subdomains={}",
                    result.host_sources.len()
                ));

                for (host, srcs) in result.host_sources {
                    let tagged: Vec<String> =
                        srcs.into_iter().map(|s| format!("passive:{s}")).collect();
                    let _ = tx.send(ScanEvent::CandidateHost {
                        hostname: host,
                        root_domain: root.clone(),
                        sources: tagged,
                        depth,
                    });
                }
            }

            ScanEvent::CandidateHost {
                hostname,
                root_domain: root,
                sources,
                depth,
            } => {
                events_processed += 1;
                if !seen_hosts.insert(hostname.clone()) {
                    if let Some(existing) = discovered_map.get_mut(&hostname) {
                        for s in sources {
                            if !existing.discovery_sources.contains(&s) {
                                existing.discovery_sources.push(s);
                            }
                        }
                    }
                    if active_workers == 0 && rx.is_empty() {
                        break;
                    }
                    continue;
                }

                if is_blacklisted(&hostname, &blacklist) {
                    skipped_by_scope += 1;
                    trace.push(format!("[scope:blacklist] skipped {hostname}"));
                    if active_workers == 0 && rx.is_empty() {
                        break;
                    }
                    continue;
                }

                let tx_w = tx.clone();
                let sem = Arc::clone(&semaphore);
                let res = resolver.clone();
                let cli = http_client.clone();
                active_workers += 1;

                tokio::spawn(async move {
                    let _permit = sem.acquire_owned().await;
                    if let Some(asset) =
                        probe_host(&res, &cli, &hostname, &root, allow_private, sources).await
                    {
                        let _ = tx_w.send(ScanEvent::AssetDiscovered { asset, depth });
                    }
                    let _ = tx_w.send(ScanEvent::WorkerFinished);
                });
            }

            ScanEvent::AssetDiscovered { asset, depth } => {
                events_processed += 1;
                let hostname = asset.hostname.clone();
                trace.push(format!(
                    "[event:asset_discovered] {} ips={:?} via={:?}",
                    hostname, asset.ip_addresses, asset.discovery_sources
                ));

                // Recursive CNAME/subdomain follow-up if within max_depth
                if depth + 1 < max_depth && preset != ScanPreset::TlsExposure {
                    for cname in &asset.dns_records.cname {
                        let clean_cname = cname.trim_end_matches('.').to_lowercase();
                        if clean_cname.ends_with(&root_domain)
                            && !seen_hosts.contains(&clean_cname)
                        {
                            let _ = tx.send(ScanEvent::CandidateHost {
                                hostname: clean_cname,
                                root_domain: root_domain.clone(),
                                sources: vec!["cname_recursion".to_string()],
                                depth: depth + 1,
                            });
                        }
                    }
                }

                discovered_map.insert(hostname.clone(), asset);

                // Chain downstream Exposure & Port Scan for TlsExposure and FullAudit presets
                if matches!(preset, ScanPreset::TlsExposure | ScanPreset::FullAudit)
                    && scanned_exposures.insert(hostname.clone())
                {
                    let tx_w = tx.clone();
                    let sem = Arc::clone(&semaphore);
                    let target_host = hostname.clone();
                    active_workers += 1;
                    trace.push(format!("[bus:dispatch] exposure_scan -> {target_host}"));

                    tokio::spawn(async move {
                        let _permit = sem.acquire_owned().await;
                        let (open_ports, findings) = scan_asset_exposures(&target_host, None).await;
                        let _ = tx_w.send(ScanEvent::ExposureCompleted {
                            hostname: target_host,
                            open_ports,
                            findings,
                        });
                        let _ = tx_w.send(ScanEvent::WorkerFinished);
                    });
                }
            }

            ScanEvent::ExposureCompleted {
                hostname,
                open_ports,
                findings,
            } => {
                events_processed += 1;
                trace.push(format!(
                    "[event:exposure_completed] {hostname} ports={open_ports:?} findings={}",
                    findings.len()
                ));
                if let Some(asset) = discovered_map.get_mut(&hostname) {
                    asset.open_ports = open_ports;
                }
                all_findings.extend(findings);
            }

            ScanEvent::WorkerFinished => {
                active_workers = active_workers.saturating_sub(1);
            }
        }

        if active_workers == 0 && rx.is_empty() {
            break;
        }
    }

    let finished_at = Utc::now();
    let mut assets: Vec<Asset> = discovered_map.into_values().collect();
    assets.sort_by(|a, b| a.hostname.cmp(&b.hostname));

    // Cap trace log to keep JSON lean
    if trace.len() > 100 {
        trace.truncate(100);
    }

    let record = PipelineRunRecord {
        id: Uuid::new_v4().to_string(),
        started_at,
        finished_at,
        target_domain: root_domain,
        preset,
        discovery_mode,
        passive_subdomains_found,
        events_processed,
        skipped_by_scope,
        assets_discovered: assets.len(),
        findings_identified: all_findings.len(),
        drift_events_generated: 0,
        trace,
    };

    Ok(PipelineOutput {
        assets,
        findings: all_findings,
        record,
    })
}
