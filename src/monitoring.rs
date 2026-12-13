use crate::models::{
    Asset, AssetSnapshotItem, BaselineSnapshot, ChangeEvent, ChangeType, Severity,
};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// Pillar 2: Continuous Monitoring & Change Detection
/// Captures point-in-time baselines and detects infrastructure drift (CipherRun --baseline pattern)
/// as well as Certificate Transparency events (certstream-server-rust pattern).
pub fn create_baseline_snapshot(assets: &[Asset], label: Option<String>) -> BaselineSnapshot {
    let mut map = HashMap::new();
    for asset in assets {
        map.insert(
            asset.hostname.clone(),
            AssetSnapshotItem {
                hostname: asset.hostname.clone(),
                ip_addresses: asset.ip_addresses.clone(),
                open_ports: asset.open_ports.clone(),
                http_status: asset.http_status,
                tls_protocol: asset.tls.as_ref().map(|t| t.protocol.clone()),
            },
        );
    }

    BaselineSnapshot {
        id: Uuid::new_v4().to_string(),
        label: label
            .filter(|l| !l.trim().is_empty())
            .unwrap_or_else(|| format!("Baseline {}", Utc::now().format("%Y-%m-%d %H:%M UTC"))),
        created_at: Utc::now(),
        assets: map,
    }
}

pub fn detect_drift(baseline: &BaselineSnapshot, current_assets: &[Asset]) -> Vec<ChangeEvent> {
    let mut events = Vec::new();
    let now = Utc::now();

    let current_map: HashMap<&str, &Asset> = current_assets
        .iter()
        .map(|a| (a.hostname.as_str(), a))
        .collect();

    // Check new assets and attribute changes
    for asset in current_assets {
        match baseline.assets.get(&asset.hostname) {
            None => {
                events.push(ChangeEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: now,
                    hostname: asset.hostname.clone(),
                    change_type: ChangeType::NewAsset,
                    severity: Severity::Medium,
                    summary: format!("New external asset discovered: {}", asset.hostname),
                    details: format!(
                        "Not present in baseline '{}'. Resolved IPs: {:?}",
                        baseline.label, asset.ip_addresses
                    ),
                });
            }
            Some(prev) => {
                let prev_ips: HashSet<&String> = prev.ip_addresses.iter().collect();
                let curr_ips: HashSet<&String> = asset.ip_addresses.iter().collect();
                if prev_ips != curr_ips {
                    events.push(ChangeEvent {
                        id: Uuid::new_v4().to_string(),
                        timestamp: now,
                        hostname: asset.hostname.clone(),
                        change_type: ChangeType::IpChanged,
                        severity: Severity::Medium,
                        summary: format!("DNS/IP resolution changed for {}", asset.hostname),
                        details: format!(
                            "Previous IPs: {:?} -> Current IPs: {:?}",
                            prev.ip_addresses, asset.ip_addresses
                        ),
                    });
                }

                let prev_ports: HashSet<u16> = prev.open_ports.iter().copied().collect();
                let curr_ports: HashSet<u16> = asset.open_ports.iter().copied().collect();

                for port in curr_ports.difference(&prev_ports) {
                    events.push(ChangeEvent {
                        id: Uuid::new_v4().to_string(),
                        timestamp: now,
                        hostname: asset.hostname.clone(),
                        change_type: ChangeType::PortOpened,
                        severity: if matches!(port, 22 | 23 | 3389 | 5432 | 3306 | 6379 | 9200) {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        summary: format!("New open port {port} detected on {}", asset.hostname),
                        details: format!("Port {port}/tcp was closed in baseline '{}'", baseline.label),
                    });
                }

                for port in prev_ports.difference(&curr_ports) {
                    events.push(ChangeEvent {
                        id: Uuid::new_v4().to_string(),
                        timestamp: now,
                        hostname: asset.hostname.clone(),
                        change_type: ChangeType::PortClosed,
                        severity: Severity::Info,
                        summary: format!("Port {port} closed on {}", asset.hostname),
                        details: format!("Port {port}/tcp is no longer reachable"),
                    });
                }

                if let Some(tls) = &asset.tls {
                    if tls.days_remaining <= 14 {
                        events.push(ChangeEvent {
                            id: Uuid::new_v4().to_string(),
                            timestamp: now,
                            hostname: asset.hostname.clone(),
                            change_type: ChangeType::CertExpiring,
                            severity: if tls.days_remaining <= 3 {
                                Severity::Critical
                            } else {
                                Severity::High
                            },
                            summary: format!(
                                "TLS certificate expiring in {} days for {}",
                                tls.days_remaining, asset.hostname
                            ),
                            details: format!("Issuer: {}, Protocol: {}", tls.issuer, tls.protocol),
                        });
                    }
                    if let Some(prev_proto) = &prev.tls_protocol {
                        if prev_proto != &tls.protocol {
                            events.push(ChangeEvent {
                                id: Uuid::new_v4().to_string(),
                                timestamp: now,
                                hostname: asset.hostname.clone(),
                                change_type: ChangeType::TlsDrift,
                                severity: Severity::Medium,
                                summary: format!("TLS protocol drift on {}", asset.hostname),
                                details: format!("{} -> {}", prev_proto, tls.protocol),
                            });
                        }
                    }
                }
            }
        }
    }

    // Check removed assets
    for (hostname, _) in &baseline.assets {
        if !current_map.contains_key(hostname.as_str()) {
            events.push(ChangeEvent {
                id: Uuid::new_v4().to_string(),
                timestamp: now,
                hostname: hostname.clone(),
                change_type: ChangeType::AssetRemoved,
                severity: Severity::Low,
                summary: format!("Asset no longer in active inventory: {hostname}"),
                details: format!("Was present in baseline '{}'", baseline.label),
            });
        }
    }

    events
}
