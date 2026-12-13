use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EasmState {
    pub schema_version: String,
    pub last_updated: DateTime<Utc>,
    pub target_domains: Vec<String>,
    #[serde(default)]
    pub scope_config: ScopeConfig,
    pub assets: Vec<Asset>,
    pub baselines: Vec<BaselineSnapshot>,
    pub change_events: Vec<ChangeEvent>,
    pub findings: Vec<ExposureFinding>,
    #[serde(default)]
    pub pipeline_runs: Vec<PipelineRunRecord>,
    #[serde(default)]
    pub nuclei_templates: Vec<NucleiTemplateRecord>,
}

impl Default for EasmState {
    fn default() -> Self {
        Self {
            schema_version: "4.0.0".to_string(),
            last_updated: Utc::now(),
            target_domains: Vec::new(),
            scope_config: ScopeConfig::default(),
            assets: Vec::new(),
            baselines: Vec::new(),
            change_events: Vec::new(),
            findings: Vec::new(),
            pipeline_runs: Vec::new(),
            nuclei_templates: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeConfig {
    pub blacklist_patterns: Vec<String>,
    pub allow_private_ips: bool,
    pub max_depth: u8,
}

impl Default for ScopeConfig {
    fn default() -> Self {
        Self {
            blacklist_patterns: vec![
                r"(?i)(logout|signout|disconnect)".to_string(),
                r"(?i)^internal\.".to_string(),
            ],
            allow_private_ips: false,
            max_depth: 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ScanPreset {
    QuickDiscovery,
    TlsExposure,
    FullAudit,
}

impl Default for ScanPreset {
    fn default() -> Self {
        Self::FullAudit
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DiscoveryMode {
    Passive,
    Active,
    Hybrid,
}

impl Default for DiscoveryMode {
    fn default() -> Self {
        Self::Hybrid
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineRunRecord {
    pub id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub target_domain: String,
    pub preset: ScanPreset,
    #[serde(default)]
    pub discovery_mode: DiscoveryMode,
    #[serde(default)]
    pub passive_subdomains_found: usize,
    pub events_processed: usize,
    pub skipped_by_scope: usize,
    pub assets_discovered: usize,
    pub findings_identified: usize,
    pub drift_events_generated: usize,
    pub trace: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NucleiTemplateRecord {
    pub id: String,
    pub name: String,
    pub author: String,
    pub severity: Severity,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub cve_id: Option<String>,
    pub remediation: String,
    pub raw_yaml: String,
    pub imported_at: DateTime<Utc>,
    pub request_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetType {
    Domain,
    Subdomain,
    IpAddress,
    ApiEndpoint,
    CloudStorage,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsRecords {
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub cname: Vec<String>,
    pub txt: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsSummary {
    pub protocol: String,
    pub cipher_suite: String,
    pub issuer: String,
    pub days_remaining: i64,
    pub grade: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub id: String,
    pub hostname: String,
    pub root_domain: String,
    pub asset_type: AssetType,
    pub ip_addresses: Vec<String>,
    pub dns_records: DnsRecords,
    pub open_ports: Vec<u16>,
    pub http_status: Option<u16>,
    pub technologies: Vec<String>,
    pub tls: Option<TlsSummary>,
    #[serde(default)]
    pub discovery_sources: Vec<String>,
    pub active: bool,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetSnapshotItem {
    pub hostname: String,
    pub ip_addresses: Vec<String>,
    pub open_ports: Vec<u16>,
    pub http_status: Option<u16>,
    pub tls_protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineSnapshot {
    pub id: String,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub assets: HashMap<String, AssetSnapshotItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeType {
    NewAsset,
    AssetRemoved,
    IpChanged,
    PortOpened,
    PortClosed,
    TlsDrift,
    CertExpiring,
    CtLogIssued,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub hostname: String,
    pub change_type: ChangeType,
    pub severity: Severity,
    pub summary: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    OpenPort,
    TlsWeakness,
    CveExposure,
    SecretLeak,
    Misconfiguration,
    NucleiTemplate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposureFinding {
    pub id: String,
    pub asset_hostname: String,
    pub category: FindingCategory,
    pub severity: Severity,
    pub title: String,
    #[serde(default)]
    pub template_id: Option<String>,
    pub cve_id: Option<String>,
    pub cvss_score: Option<f32>,
    pub evidence: String,
    pub remediation: String,
    pub detected_at: DateTime<Utc>,
    pub status: String,
}

#[derive(Debug, Deserialize)]
pub struct DiscoverRequest {
    pub domain: String,
    pub wordlist: Option<Vec<String>>,
    #[serde(default)]
    pub discovery_mode: DiscoveryMode,
}

#[derive(Debug, Deserialize)]
pub struct PipelineRunRequest {
    pub domain: String,
    #[serde(default)]
    pub preset: ScanPreset,
    #[serde(default)]
    pub discovery_mode: DiscoveryMode,
    pub wordlist: Option<Vec<String>>,
    pub blacklist_patterns: Option<Vec<String>>,
    pub allow_private_ips: Option<bool>,
    pub max_depth: Option<u8>,
}

#[derive(Debug, Deserialize)]
pub struct BaselineRequest {
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ExposureScanRequest {
    pub hostname: String,
    pub ports: Option<Vec<u16>>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateFindingStatusRequest {
    pub status: String,
}

#[derive(Debug, Deserialize)]
pub struct ImportNucleiTemplateRequest {
    pub yaml_content: String,
}

#[derive(Debug, Deserialize)]
pub struct RunNucleiScanRequest {
    pub template_ids: Vec<String>,
    pub targets: Vec<String>,
}
