use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use serde_json::{json, Value};
use tracing::info;
use uuid::Uuid;

use crate::{
    llm::generate_remediation_advice,
    state::{AppState, Node, NodeKind, NodeStatus, TaskKind},
};

const EVIDENCE_ROOT: &str = "evidence";
const DEFAULT_REPORT_PATH: &str = "./report.md";

/// Saves raw tool outputs (Nmap XML, Nuclei JSON) and a graph snapshot for `target`
/// under `./evidence/<target>/<timestamp>/`.
pub fn save_evidence(state: &AppState, target: &str) -> Result<PathBuf> {
    save_evidence_in(Path::new("."), state, target)
}

/// Saves evidence relative to `base_dir` (useful for isolated unit tests).
pub fn save_evidence_in(base_dir: &Path, state: &AppState, target: &str) -> Result<PathBuf> {
    let safe_target = sanitize_path_segment(target);
    let timestamp = format_utc_timestamp(SystemTime::now());
    let evidence_dir = base_dir
        .join(EVIDENCE_ROOT)
        .join(safe_target)
        .join(timestamp);
    fs::create_dir_all(&evidence_dir)
        .with_context(|| format!("creating evidence directory {}", evidence_dir.display()))?;

    let nmap_xml = build_nmap_xml(state);
    let nmap_path = evidence_dir.join("nmap.xml");
    fs::write(&nmap_path, nmap_xml)
        .with_context(|| format!("writing Nmap XML to {}", nmap_path.display()))?;

    let nuclei_json = build_nuclei_json(state)?;
    let nuclei_path = evidence_dir.join("nuclei.json");
    fs::write(&nuclei_path, nuclei_json)
        .with_context(|| format!("writing Nuclei JSON to {}", nuclei_path.display()))?;

    let graph_dump = serde_json::to_string_pretty(&json!({
        "strategy": state.strategy,
        "compromise_depth": state.compromise_depth,
        "nodes": state.nodes,
        "edges": state.edges,
    }))
    .context("serializing graph JSON snapshot")?;
    let graph_json_path = evidence_dir.join("graph.json");
    fs::write(&graph_json_path, graph_dump)
        .with_context(|| format!("writing graph JSON to {}", graph_json_path.display()))?;

    capture_graph_snapshot(&evidence_dir);
    info!(dir = %evidence_dir.display(), "saved evidence artifacts");
    Ok(evidence_dir)
}

/// Generates a Markdown penetration test report at `./report.md`.
pub fn generate_markdown_report(state: &AppState, llm_summary: &str) -> Result<PathBuf> {
    generate_markdown_report_to(Path::new(DEFAULT_REPORT_PATH), state, llm_summary)
}

/// Generates a Markdown penetration test report at `output_path`.
pub fn generate_markdown_report_to(
    output_path: &Path,
    state: &AppState,
    llm_summary: &str,
) -> Result<PathBuf> {
    if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating report parent directory {}", parent.display()))?;
    }

    let markdown = render_markdown_report(state, llm_summary);
    fs::write(output_path, markdown)
        .with_context(|| format!("writing Markdown report to {}", output_path.display()))?;

    info!(path = %output_path.display(), "generated Markdown report");
    Ok(output_path.to_path_buf())
}

/// Renders the full Markdown report string without performing file I/O.
pub fn render_markdown_report(state: &AppState, llm_summary: &str) -> String {
    let mut md = String::new();
    let timestamp = format_utc_timestamp(SystemTime::now());

    let _ = writeln!(md, "# GHOST Penetration Test Report\n");
    let _ = writeln!(md, "- **Generated (UTC):** `{timestamp}`");
    let _ = writeln!(md, "- **Detected Strategy:** `{}`", state.strategy);
    let _ = writeln!(
        md,
        "- **Total Assets:** {} | **Compromise Depth:** {}\n",
        state.nodes.len(),
        state.compromise_depth
    );

    // 1. Executive Summary
    let _ = writeln!(md, "## Executive Summary\n");
    let summary = llm_summary.trim();
    if summary.is_empty() {
        let _ = writeln!(md, "_No executive summary was provided._\n");
    } else {
        let _ = writeln!(md, "{summary}\n");
    }

    // 2. Scope & Methodology
    let _ = writeln!(md, "## Scope & Methodology\n");
    let targets: Vec<&Node> = state
        .nodes
        .iter()
        .filter(|node| {
            matches!(
                node.kind,
                NodeKind::Domain | NodeKind::Ip | NodeKind::InternalNet | NodeKind::Service
            )
        })
        .collect();
    let _ = writeln!(md, "### Targets\n");
    if targets.is_empty() {
        let _ = writeln!(md, "- _No target assets recorded._");
    } else {
        for target in targets {
            let _ = writeln!(
                md,
                "- `{}` ({}, status: `{}`)",
                escape_inline_code(&target.label),
                node_kind_label(target.kind),
                node_status_label(target.status)
            );
        }
    }

    let _ = writeln!(md, "\n### Methodology & Tools Used\n");
    let mut tools = BTreeSet::new();
    for task in &state.tasks {
        tools.insert(task_kind_label(task.kind).to_owned());
    }
    for node in &state.nodes {
        if let Some(tool) = node.metadata.get("tool").and_then(Value::as_str) {
            tools.insert(tool.to_owned());
        }
    }
    if tools.is_empty() {
        let _ = writeln!(md, "- Automated asset discovery and TUI inventory review");
    } else {
        for tool in tools {
            let _ = writeln!(md, "- {tool}");
        }
    }
    if !state.failed_tools.is_empty() {
        let mut failed: Vec<&str> = state.failed_tools.iter().map(String::as_str).collect();
        failed.sort_unstable();
        let _ = writeln!(md, "- **Disabled/Failed Tools:** {}", failed.join(", "));
    }
    let _ = writeln!(md);

    // 3. Findings
    let _ = writeln!(md, "## Findings\n");
    let findings: Vec<&Node> = state
        .nodes
        .iter()
        .filter(|node| matches!(node.kind, NodeKind::Vuln | NodeKind::Credential))
        .collect();
    if findings.is_empty() {
        let _ = writeln!(md, "_No vulnerability or credential findings recorded._\n");
    } else {
        let _ = writeln!(md, "| Type | Label | Status | Details |");
        let _ = writeln!(md, "| --- | --- | --- | --- |");
        for node in findings {
            let details = format_finding_details(node);
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} |",
                escape_table_cell(node_kind_label(node.kind)),
                escape_table_cell(&node.label),
                escape_table_cell(node_status_label(node.status)),
                escape_table_cell(&details)
            );
        }
        let _ = writeln!(md);
    }

    // 4. Attack Path
    let _ = writeln!(md, "## Attack Path\n");
    let chain = compromised_attack_chain(state);
    if chain.is_empty() {
        let _ = writeln!(md, "_No compromised hosts recorded._\n");
    } else {
        for (step, (depth, node)) in chain.iter().enumerate() {
            let parent_note = node
                .metadata
                .get("parent")
                .and_then(Value::as_str)
                .map(|parent| format!(" (parent: `{parent}`)"))
                .unwrap_or_default();
            let _ = writeln!(
                md,
                "{}. **{}** (`{}`, depth {}){}",
                step + 1,
                escape_markdown_text(&node.label),
                node_kind_label(node.kind),
                depth,
                parent_note
            );
        }
        let _ = writeln!(md);
    }

    // 5. Remediation
    let _ = writeln!(md, "## Remediation\n");
    let advice_items = generate_remediation_advice(state);
    if advice_items.is_empty() {
        let _ = writeln!(
            md,
            "- Continue routine attack-surface monitoring and access control reviews."
        );
    } else {
        for (finding, advice) in advice_items {
            let _ = writeln!(
                md,
                "- **{}**: {}",
                escape_markdown_text(&finding),
                advice
            );
        }
    }

    md
}

fn compromised_attack_chain(state: &AppState) -> Vec<(usize, &Node)> {
    let compromised: Vec<(usize, &Node)> = state
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, node)| node.status == NodeStatus::Compromised)
        .collect();
    if compromised.is_empty() {
        return Vec::new();
    }

    let compromised_ids: HashSet<Uuid> = compromised.iter().map(|(_, node)| node.id).collect();
    let mut parent_map: HashMap<Uuid, Uuid> = HashMap::new();

    for edge in &state.edges {
        if compromised_ids.contains(&edge.source)
            && compromised_ids.contains(&edge.target)
            && edge.source != edge.target
        {
            parent_map.entry(edge.target).or_insert(edge.source);
        }
    }
    for (_, node) in &compromised {
        if let Some(parent_id) = node
            .metadata
            .get("parent")
            .and_then(Value::as_str)
            .and_then(|raw| Uuid::parse_str(raw.trim()).ok())
        {
            if compromised_ids.contains(&parent_id) && parent_id != node.id {
                parent_map.insert(node.id, parent_id);
            }
        }
    }

    let mut ranked: Vec<(usize, usize, &Node)> = compromised
        .into_iter()
        .map(|(order_idx, node)| {
            let mut depth = 0usize;
            let mut cursor = node.id;
            let mut visited = HashSet::from([cursor]);
            while let Some(&parent) = parent_map.get(&cursor) {
                if !visited.insert(parent) {
                    break;
                }
                depth += 1;
                cursor = parent;
            }
            (depth, order_idx, node)
        })
        .collect();

    ranked.sort_by_key(|(depth, order_idx, _)| (*depth, *order_idx));
    ranked
        .into_iter()
        .map(|(depth, _, node)| (depth, node))
        .collect()
}

fn format_finding_details(node: &Node) -> String {
    if let Some(vars) = node.metadata.get("variables").and_then(Value::as_array) {
        let names: Vec<&str> = vars.iter().filter_map(Value::as_str).collect();
        return format!("redacted variables: {}", names.join(", "));
    }

    let mut parts = Vec::new();
    let mut keys: Vec<&String> = node.metadata.keys().collect();
    keys.sort();
    for key in keys.into_iter().take(4) {
        if let Some(val) = node.metadata.get(key) {
            parts.push(format!("{key}={val}"));
        }
    }
    if parts.is_empty() {
        "No additional metadata".to_owned()
    } else {
        parts.join("; ")
    }
}

fn build_nmap_xml(state: &AppState) -> String {
    let raw_xmls: Vec<&str> = state
        .nodes
        .iter()
        .filter_map(|node| node.metadata.get("nmap_xml").and_then(Value::as_str))
        .collect();
    if !raw_xmls.is_empty() {
        return raw_xmls.join("\n");
    }

    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nmaprun scanner=\"ghost\">\n");
    for node in &state.nodes {
        if matches!(
            node.kind,
            NodeKind::Domain | NodeKind::Ip | NodeKind::Port | NodeKind::Service
        ) {
            let _ = writeln!(
                xml,
                "  <host id=\"{}\" kind=\"{}\" status=\"{}\"><label>{}</label></host>",
                node.id,
                node_kind_label(node.kind),
                node_status_label(node.status),
                escape_xml(&node.label)
            );
        }
    }
    xml.push_str("</nmaprun>\n");
    xml
}

fn build_nuclei_json(state: &AppState) -> Result<String> {
    let raw_findings: Vec<&Value> = state
        .nodes
        .iter()
        .filter_map(|node| node.metadata.get("nuclei_json"))
        .collect();
    if !raw_findings.is_empty() {
        return serde_json::to_string_pretty(&raw_findings)
            .context("serializing raw Nuclei findings");
    }

    let vulns: Vec<Value> = state
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Vuln)
        .map(|node| {
            json!({
                "id": node.id,
                "template-id": node.label,
                "status": node.status,
                "metadata": node.metadata,
            })
        })
        .collect();
    serde_json::to_string_pretty(&vulns).context("serializing Nuclei JSON findings")
}

fn capture_graph_snapshot(evidence_dir: &Path) {
    #[cfg(target_os = "linux")]
    {
        let xwd_path = evidence_dir.join("graph.xwd");
        match std::process::Command::new("xwd")
            .arg("-root")
            .arg("-silent")
            .arg("-out")
            .arg(&xwd_path)
            .output()
        {
            Ok(out) if out.status.success() => {
                info!(path = %xwd_path.display(), "captured Linux xwd graph snapshot");
            }
            Ok(out) => {
                tracing::warn!(status = ?out.status, "xwd snapshot exited non-zero; continuing with graph.json");
            }
            Err(error) => {
                tracing::warn!(%error, "xwd unavailable; continuing with graph.json");
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let png_path = evidence_dir.join("graph.png");
        match std::process::Command::new("screencapture")
            .arg("-x")
            .arg(&png_path)
            .output()
        {
            Ok(out) if out.status.success() => {
                info!(path = %png_path.display(), "captured macOS PNG graph snapshot");
            }
            Ok(out) => {
                tracing::warn!(status = ?out.status, "screencapture exited non-zero; continuing with graph.json");
            }
            Err(error) => {
                tracing::warn!(%error, "screencapture unavailable; continuing with graph.json");
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        tracing::debug!(
            dir = %evidence_dir.display(),
            "skipping PNG screen capture on Windows; saved graph.json snapshot"
        );
    }
}

fn sanitize_path_segment(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "unknown_target".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn format_utc_timestamp(now: SystemTime) -> String {
    let duration = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = duration.as_secs();
    let millis = duration.subsec_millis();

    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}_{millis:03}Z")
}

// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn node_kind_label(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Domain => "domain",
        NodeKind::Ip => "ip",
        NodeKind::Port => "port",
        NodeKind::Service => "service",
        NodeKind::Vuln => "vuln",
        NodeKind::Credential => "credential",
        NodeKind::InternalNet => "internal_net",
    }
}

fn node_status_label(status: NodeStatus) -> &'static str {
    match status {
        NodeStatus::Discovered => "discovered",
        NodeStatus::Scanning => "scanning",
        NodeStatus::Exploited => "exploited",
        NodeStatus::Compromised => "compromised",
    }
}

fn task_kind_label(kind: TaskKind) -> &'static str {
    match kind {
        TaskKind::RunNmap => "Nmap discovery scan",
        TaskKind::RunNuclei => "Nuclei vulnerability scan",
        TaskKind::ReviewMitigation => "Defensive mitigation review",
    }
}

fn escape_table_cell(raw: &str) -> String {
    raw.replace('|', "\\|")
        .replace('\r', " ")
        .replace('\n', " ")
}

fn escape_inline_code(raw: &str) -> String {
    raw.replace('`', "'")
}

fn escape_markdown_text(raw: &str) -> String {
    raw.replace(['*', '_', '`'], "")
}

fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Edge, QueuedTask};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!("ghost_{prefix}_{}", Uuid::new_v4()));
            fs::create_dir_all(&path).expect("temp dir should be created");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_state() -> AppState {
        let mut state = AppState::default();
        state.compromise_depth = 2;

        let mut root = Node::new("edge-gw.example.com", NodeKind::Domain);
        root.status = NodeStatus::Compromised;
        let root_id = state.add_node(root);

        let mut pivot = Node::new("10.0.1.10", NodeKind::Ip);
        pivot.status = NodeStatus::Compromised;
        pivot
            .metadata
            .insert("parent".to_owned(), json!(root_id.to_string()));
        let pivot_id = state.add_node(pivot);
        state.edges.push(Edge {
            source: root_id,
            target: pivot_id,
            relationship: "pivot_subnet".to_owned(),
        });

        let mut deep = Node::new("192.168.10.5", NodeKind::Ip);
        deep.status = NodeStatus::Compromised;
        deep.metadata
            .insert("parent".to_owned(), json!(pivot_id.to_string()));
        let deep_id = state.add_node(deep);
        state.edges.push(Edge {
            source: pivot_id,
            target: deep_id,
            relationship: "pivot_subnet".to_owned(),
        });

        let mut vuln = Node::new("CVE-2024-9999", NodeKind::Vuln);
        vuln.metadata.insert("tool".to_owned(), json!("nuclei"));
        state.add_node(vuln);

        let mut cred = Node::new("redacted:.env", NodeKind::Credential);
        cred.metadata.insert("redacted".to_owned(), json!(true));
        cred.metadata
            .insert("variables".to_owned(), json!(["DB_PASSWORD", "API_KEY"]));
        state.add_node(cred);

        state.queue_task(QueuedTask::new(TaskKind::RunNmap, Some(pivot_id)));
        state
    }

    #[test]
    fn save_evidence_creates_target_timestamp_folder_with_outputs() {
        let temp = TempDir::new("evidence");
        let state = sample_state();

        let dir = save_evidence_in(&temp.path, &state, "edge-gw.example.com")
            .expect("evidence should save");

        assert!(dir.starts_with(temp.path.join("evidence").join("edge-gw.example.com")));
        assert!(dir.join("nmap.xml").is_file());
        assert!(dir.join("nuclei.json").is_file());
        assert!(dir.join("graph.json").is_file());

        let nmap_contents = fs::read_to_string(dir.join("nmap.xml")).expect("read nmap.xml");
        assert!(nmap_contents.contains("<nmaprun"));
        assert!(nmap_contents.contains("edge-gw.example.com"));

        let nuclei_contents =
            fs::read_to_string(dir.join("nuclei.json")).expect("read nuclei.json");
        assert!(nuclei_contents.contains("CVE-2024-9999"));
    }

    #[test]
    fn generate_markdown_report_contains_all_required_sections_and_ordered_attack_path() {
        let temp = TempDir::new("report");
        let state = sample_state();
        let report_path = temp.path.join("report.md");

        let summary = "- Critical RCE exposed on edge gateway.\n- Pivoted into internal subnet.\n- High business impact from credential exposure.";
        let written = generate_markdown_report_to(&report_path, &state, summary)
            .expect("report generation should succeed");

        assert_eq!(written, report_path);
        let content = fs::read_to_string(&report_path).expect("read report.md");

        for section in [
            "## Executive Summary",
            "## Scope & Methodology",
            "## Findings",
            "## Attack Path",
            "## Remediation",
        ] {
            assert!(content.contains(section), "missing section {section}");
        }
        assert!(content.contains("Critical RCE exposed on edge gateway."));
        assert!(content.contains("| vuln | CVE-2024-9999 |"));
        assert!(content.contains("| credential | redacted:.env |"));

        let root_pos = content.find("edge-gw.example.com").expect("root in path");
        let pivot_pos = content.find("10.0.1.10").expect("pivot in path");
        let deep_pos = content.find("192.168.10.5").expect("deep in path");
        assert!(root_pos < pivot_pos && pivot_pos < deep_pos);
    }
}
