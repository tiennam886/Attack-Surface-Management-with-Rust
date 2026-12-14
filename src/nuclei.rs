use crate::models::{ExposureFinding, FindingCategory, NucleiTemplateRecord, Severity};
use chrono::Utc;
use futures::stream::{self, StreamExt};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
struct RawNucleiTemplate {
    id: String,
    info: RawTemplateInfo,
    #[serde(default)]
    http: Vec<RawHttpRequest>,
    #[serde(default)]
    requests: Vec<RawHttpRequest>,
}

#[derive(Debug, Deserialize)]
struct RawTemplateInfo {
    name: String,
    #[serde(default)]
    author: AuthorField,
    #[serde(default = "default_severity")]
    severity: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    remediation: Option<String>,
    #[serde(default)]
    tags: TagsField,
    #[serde(default)]
    classification: Option<RawClassification>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AuthorField {
    Single(String),
    Multiple(Vec<String>),
}

impl Default for AuthorField {
    fn default() -> Self {
        Self::Single("unknown".to_string())
    }
}

impl AuthorField {
    fn as_string(&self) -> String {
        match self {
            Self::Single(s) => s.clone(),
            Self::Multiple(v) => v.join(", "),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum TagsField {
    CommaSeparated(String),
    List(Vec<String>),
}

impl Default for TagsField {
    fn default() -> Self {
        Self::List(Vec::new())
    }
}

impl TagsField {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::CommaSeparated(s) => s
                .split(',')
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect(),
            Self::List(v) => v
                .into_iter()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawClassification {
    #[serde(rename = "cve-id", default)]
    cve_id: Option<CveIdField>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CveIdField {
    Single(String),
    List(Vec<String>),
}

impl CveIdField {
    fn first(&self) -> Option<String> {
        match self {
            Self::Single(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Self::List(v) => v.first().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
struct RawHttpRequest {
    #[serde(default = "default_method")]
    method: String,
    #[serde(default)]
    path: Vec<String>,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    redirects: Option<bool>,
    #[serde(rename = "max-redirects", default)]
    max_redirects: Option<usize>,
    #[serde(rename = "matchers-condition", default = "default_or")]
    matchers_condition: String,
    #[serde(default)]
    matchers: Vec<RawMatcher>,
    #[serde(rename = "stop-at-first-match", default)]
    stop_at_first_match: bool,
}

#[derive(Debug, Deserialize, Clone)]
struct RawMatcher {
    #[serde(rename = "type")]
    matcher_type: String,
    #[serde(default)]
    part: Option<String>,
    #[serde(default)]
    words: Vec<String>,
    #[serde(default)]
    regex: Vec<String>,
    #[serde(default)]
    status: Vec<u16>,
    #[serde(default = "default_or")]
    condition: String,
    #[serde(default)]
    negative: bool,
    #[serde(rename = "case-insensitive", default)]
    case_insensitive: bool,
}

#[derive(Debug, Serialize)]
pub struct NucleiScanSummary {
    pub templates_executed: usize,
    pub targets_scanned: usize,
    pub matches_found: usize,
    pub errors: Vec<String>,
}

fn default_severity() -> String {
    "info".to_string()
}

fn default_method() -> String {
    "GET".to_string()
}

fn default_or() -> String {
    "or".to_string()
}

fn parse_severity(s: &str) -> Severity {
    match s.trim().to_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

pub fn parse_nuclei_yaml(raw_yaml: &str) -> Result<Vec<NucleiTemplateRecord>, String> {
    let trimmed = raw_yaml.trim();
    if trimmed.is_empty() {
        return Err("Nuclei template YAML cannot be empty".to_string());
    }

    let mut parsed_records = Vec::new();
    for doc in serde_yaml::Deserializer::from_str(trimmed) {
        let tpl: RawNucleiTemplate = RawNucleiTemplate::deserialize(doc)
            .map_err(|e| format!("Invalid Nuclei YAML template: {e}"))?;

        let http_reqs = if !tpl.http.is_empty() {
            tpl.http
        } else {
            tpl.requests
        };

        if http_reqs.is_empty() {
            return Err(format!(
                "Template '{}' does not contain any 'http' or 'requests' blocks",
                tpl.id
            ));
        }

        let cve_id = tpl
            .info
            .classification
            .as_ref()
            .and_then(|c| c.cve_id.as_ref())
            .and_then(|c| c.first())
            .or_else(|| {
                let upper = tpl.id.to_uppercase();
                if upper.starts_with("CVE-") {
                    Some(upper)
                } else {
                    None
                }
            });

        let severity = parse_severity(&tpl.info.severity);
        let tags = tpl.info.tags.into_vec();
        let description = tpl
            .info
            .description
            .unwrap_or_else(|| format!("Nuclei template match for {}", tpl.info.name));
        let remediation = tpl.info.remediation.unwrap_or_else(|| {
            "Review the matched endpoint and apply vendor patches or restrict external exposure."
                .to_string()
        });

        parsed_records.push(NucleiTemplateRecord {
            id: tpl.id.trim().to_string(),
            name: tpl.info.name.trim().to_string(),
            author: tpl.info.author.as_string(),
            severity,
            description,
            tags,
            cve_id,
            remediation,
            raw_yaml: trimmed.to_string(),
            imported_at: Utc::now(),
            request_count: http_reqs.len(),
        });
    }

    if parsed_records.is_empty() {
        return Err("No valid Nuclei templates found in YAML".to_string());
    }

    Ok(parsed_records)
}

pub async fn run_nuclei_templates_scan(
    templates: &[NucleiTemplateRecord],
    targets: &[String],
) -> (Vec<ExposureFinding>, NucleiScanSummary) {
    let mut jobs = Vec::new();
    for tpl in templates {
        if let Ok(raw) = serde_yaml::from_str::<RawNucleiTemplate>(&tpl.raw_yaml) {
            for target in targets {
                let clean = target.trim().to_lowercase();
                if !clean.is_empty() {
                    jobs.push((tpl.clone(), raw.http.clone(), raw.requests.clone(), clean));
                }
            }
        }
    }

    let total_templates = templates.len();
    let total_targets = targets.len();

    let results = stream::iter(jobs)
        .map(|(tpl, http, requests, target)| async move {
            let req_blocks = if !http.is_empty() { http } else { requests };
            execute_template_on_target(&tpl, &req_blocks, &target).await
        })
        .buffer_unordered(16)
        .collect::<Vec<_>>()
        .await;

    let mut findings = Vec::new();
    let mut errors = Vec::new();
    for res in results {
        match res {
            Ok(Some(finding)) => findings.push(finding),
            Ok(None) => {}
            Err(err) => errors.push(err),
        }
    }

    let summary = NucleiScanSummary {
        templates_executed: total_templates,
        targets_scanned: total_targets,
        matches_found: findings.len(),
        errors,
    };

    (findings, summary)
}

async fn execute_template_on_target(
    tpl: &NucleiTemplateRecord,
    req_blocks: &[RawHttpRequest],
    target: &str,
) -> Result<Option<ExposureFinding>, String> {
    let base_urls = if target.starts_with("http://") || target.starts_with("https://") {
        vec![target.trim_end_matches('/').to_string()]
    } else {
        vec![format!("https://{target}"), format!("http://{target}")]
    };

    for req_block in req_blocks {
        let redirect_policy = match (req_block.redirects, req_block.max_redirects) {
            (Some(true), Some(max)) => Policy::limited(max),
            (Some(true), None) => Policy::limited(5),
            _ => Policy::none(),
        };

        let client = Client::builder()
            .timeout(Duration::from_secs(6))
            .danger_accept_invalid_certs(true)
            .redirect(redirect_policy)
            .build()
            .map_err(|e| format!("HTTP client error: {e}"))?;

        let paths = if req_block.path.is_empty() {
            vec!["{{BaseURL}}".to_string()]
        } else {
            req_block.path.clone()
        };

        for base_url in &base_urls {
            let hostname = base_url
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or(target);

            for raw_path in &paths {
                let url = raw_path
                    .replace("{{BaseURL}}", base_url)
                    .replace("{{RootURL}}", base_url)
                    .replace("{{Hostname}}", hostname);

                let method = req_block
                    .method
                    .parse::<reqwest::Method>()
                    .unwrap_or(reqwest::Method::GET);

                let mut headers = HeaderMap::new();
                for (k, v) in &req_block.headers {
                    if let (Ok(name), Ok(val)) = (
                        HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_str(&v.replace("{{Hostname}}", hostname)),
                    ) {
                        headers.insert(name, val);
                    }
                }

                let mut builder = client.request(method.clone(), &url).headers(headers);
                if let Some(body) = &req_block.body {
                    builder = builder.body(body.clone());
                }

                if let Ok(resp) = builder.send().await {
                    let status = resp.status().as_u16();
                    let http_version = format!("{:?}", resp.version());
                    let mut header_str = resp
                        .headers()
                        .iter()
                        .map(|(k, v)| format!("{}: {}", k.as_str(), v.to_str().unwrap_or("")))
                        .collect::<Vec<_>>()
                        .join("\n");
                    header_str.push_str(&format!("\nx-http-protocol: {http_version}"));
                    let body_text = resp.text().await.unwrap_or_default();

                    if evaluate_matchers(
                        &req_block.matchers,
                        &req_block.matchers_condition,
                        status,
                        &header_str,
                        &body_text,
                    ) {
                        return Ok(Some(ExposureFinding {
                            id: Uuid::new_v4().to_string(),
                            asset_hostname: hostname.to_string(),
                            category: FindingCategory::NucleiTemplate,
                            severity: tpl.severity.clone(),
                            title: format!("[Nuclei: {}] {}", tpl.id, tpl.name),
                            template_id: Some(tpl.id.clone()),
                            cve_id: tpl.cve_id.clone(),
                            cvss_score: None,
                            evidence: format!(
                                "Matched template '{}' via {} {} (HTTP {})",
                                tpl.id, method, url, status
                            ),
                            remediation: tpl.remediation.clone(),
                            detected_at: Utc::now(),
                            status: "open".to_string(),
                        }));
                    }
                }

                if req_block.stop_at_first_match {
                    break;
                }
            }
        }
    }

    Ok(None)
}

fn evaluate_matchers(
    matchers: &[RawMatcher],
    matchers_condition: &str,
    status: u16,
    headers: &str,
    body: &str,
) -> bool {
    if matchers.is_empty() {
        return false;
    }

    let is_and = matchers_condition.eq_ignore_ascii_case("and");
    if is_and {
        matchers
            .iter()
            .all(|m| evaluate_single_matcher(m, status, headers, body))
    } else {
        matchers
            .iter()
            .any(|m| evaluate_single_matcher(m, status, headers, body))
    }
}

fn evaluate_single_matcher(
    matcher: &RawMatcher,
    status: u16,
    headers: &str,
    body: &str,
) -> bool {
    let target_text = match matcher.part.as_deref().unwrap_or("body") {
        "header" | "headers" => headers.to_string(),
        "all" => format!("{headers}\n\n{body}"),
        _ => body.to_string(),
    };

    let cond_and = matcher.condition.eq_ignore_ascii_case("and");

    let raw_matched = match matcher.matcher_type.to_lowercase().as_str() {
        "status" => matcher.status.contains(&status),
        "word" => {
            if matcher.words.is_empty() {
                false
            } else {
                let hay = if matcher.case_insensitive {
                    target_text.to_lowercase()
                } else {
                    target_text
                };
                let check = |w: &String| {
                    if matcher.case_insensitive {
                        hay.contains(&w.to_lowercase())
                    } else {
                        hay.contains(w.as_str())
                    }
                };
                if cond_and {
                    matcher.words.iter().all(check)
                } else {
                    matcher.words.iter().any(check)
                }
            }
        }
        "regex" => {
            if matcher.regex.is_empty() {
                false
            } else {
                let check = |pat: &String| {
                    Regex::new(pat)
                        .map(|re| re.is_match(&target_text))
                        .unwrap_or(false)
                };
                if cond_and {
                    matcher.regex.iter().all(check)
                } else {
                    matcher.regex.iter().any(check)
                }
            }
        }
        _ => false,
    };

    if matcher.negative {
        !raw_matched
    } else {
        raw_matched
    }
}
