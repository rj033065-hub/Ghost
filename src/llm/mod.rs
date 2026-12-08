use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tracing::warn;
use uuid::Uuid;

use crate::{
    state::{AppState, LogEntry, LogLevel, Node, NodeKind, NodeStatus, QueuedTask, SharedAppState},
    strategy::{detect_strategy, Strategy},
};

const OLLAMA_GENERATE_URL: &str = "http://localhost:11434/api/generate";
const MAX_CONTEXT_ITEMS: usize = 20;

pub struct OllamaClient {
    client: Client,
}

impl Default for OllamaClient {
    fn default() -> Self {
        Self::new()
    }
}

impl OllamaClient {
    pub fn new() -> Self {
        Self {
            client: Client::new(),
        }
    }

    pub async fn generate(&self, prompt: &str) -> Result<String> {
        let response = self
            .client
            .post(OLLAMA_GENERATE_URL)
            .json(&GenerateRequest {
                model: "llama3",
                prompt,
                stream: false,
                format: Some("json"),
            })
            .send()
            .await
            .context("sending request to local Ollama")?
            .error_for_status()
            .context("Ollama returned an unsuccessful HTTP status")?
            .json::<GenerateResponse>()
            .await
            .context("parsing Ollama generate response")?;

        if response.response.trim().is_empty() {
            bail!("Ollama returned an empty response");
        }
        Ok(response.response)
    }

    async fn generate_text_with_timeout(&self, prompt: &str, timeout: Duration) -> Result<String> {
        let client = Client::builder()
            .timeout(timeout)
            .build()
            .context("building Ollama HTTP client")?;
        let response = client
            .post(OLLAMA_GENERATE_URL)
            .json(&GenerateRequest {
                model: "llama3",
                prompt,
                stream: false,
                format: None,
            })
            .send()
            .await
            .context("sending request to local Ollama")?
            .error_for_status()
            .context("Ollama returned an unsuccessful HTTP status")?
            .json::<GenerateResponse>()
            .await
            .context("parsing Ollama generate response")?;

        let trimmed = response.response.trim();
        if trimmed.is_empty() {
            bail!("Ollama returned an empty response");
        }
        Ok(trimmed.to_owned())
    }

    pub fn suggest_next_steps_prompt(state: &AppState) -> Result<String> {
        let strategy = detect_strategy(state);
        let strategy_guidance = match strategy {
            Strategy::Windows => {
                "Focus on Windows/SMB tooling such as Impacket (secretsdump, psexec, smbclient)."
            }
            Strategy::Kubernetes => {
                "Focus on Kubernetes enumeration tooling such as kubectl and kube-hunter."
            }
            Strategy::Linux => "Focus on Linux host enumeration and privilege escalation checks.",
            Strategy::Generic => "Focus on general service enumeration and security review.",
        };
        let (failed_tools, failed_instruction) = if state.failed_tools.is_empty() {
            ("none".to_owned(), String::new())
        } else {
            let mut failed: Vec<&str> = state.failed_tools.iter().map(String::as_str).collect();
            failed.sort_unstable();
            let list = failed.join(", ");
            let instruction = format!(" Do not suggest or rely on failed/disabled tools: {list}.");
            (list, instruction)
        };
        let recent_nodes: Vec<_> = state.nodes.iter().rev().take(MAX_CONTEXT_ITEMS).collect();
        let nodes_json =
            serde_json::to_string(&recent_nodes).context("serializing node context")?;

        Ok(format!(
            "You are an offensive security operator. Current strategy: {strategy}. Failed tools: {failed_tools}. Compromise depth: {}. Suggest 3 next actions to maximize impact.{failed_instruction}\n\
             {strategy_guidance}\n\
             Return only a JSON object with this shape:\n\
             {{\"strategy\":\"{strategy}\",\"steps\":[\"step 1\",\"step 2\",\"step 3\"]}}\n\
             Recent discovered nodes (newest first): {nodes_json}",
            state.compromise_depth
        ))
    }

    pub async fn suggest_next_steps(&self, shared_state: &SharedAppState) -> Result<String> {
        let prompt = {
            let state = shared_state
                .lock()
                .map_err(|error| anyhow!("app state lock poisoned: {error}"))?;
            Self::suggest_next_steps_prompt(&state)?
        };
        self.generate(&prompt).await
    }

    /// Generates an executive summary for the penetration test report using local Ollama,
    /// falling back to a deterministic 3-bullet summary when Ollama is unavailable.
    pub fn generate_report_summary(&self, state: &AppState) -> Result<String> {
        let prompt = build_report_summary_prompt(state)?;
        let llm_result = run_blocking_future(async move {
            self.generate_text_with_timeout(&prompt, Duration::from_secs(2))
                .await
        });

        match llm_result {
            Ok(summary) => Ok(summary),
            Err(error) => {
                warn!(%error, "local Ollama unavailable for report summary; using deterministic fallback");
                Ok(fallback_report_summary(state))
            }
        }
    }
}

/// Builds the prompt used by [`generate_report_summary`].
pub fn build_report_summary_prompt(state: &AppState) -> Result<String> {
    let state_json =
        serde_json::to_string(state).context("serializing AppState for report summary")?;
    Ok(format!(
        "Summarize the following penetration test findings in 3 bullet points. Focus on critical risks and business impact. {state_json}"
    ))
}

/// Generates a 3-bullet executive summary for `state` using local Ollama when reachable,
/// or a deterministic fallback summary offline.
pub fn generate_report_summary(state: &AppState) -> Result<String> {
    OllamaClient::new().generate_report_summary(state)
}

/// Generates tailored remediation guidance for each critical finding (`Vuln`, `Credential`,
/// or `Compromised` node) in `state`.
pub fn generate_remediation_advice(state: &AppState) -> Vec<(String, String)> {
    let critical_nodes: Vec<&Node> = state
        .nodes
        .iter()
        .filter(|node| {
            matches!(node.kind, NodeKind::Vuln | NodeKind::Credential)
                || node.status == NodeStatus::Compromised
        })
        .collect();

    critical_nodes
        .into_iter()
        .map(|node| {
            let advice = match node.kind {
                NodeKind::Vuln => format!(
                    "Apply vendor patches or compensating network controls for `{}` and validate remediation with a follow-up scan.",
                    node.label
                ),
                NodeKind::Credential => {
                    if node.metadata.get("redacted").and_then(serde_json::Value::as_bool)
                        == Some(true)
                    {
                        "Rotate all exposed secrets referenced in this credential artifact, migrate values to a managed secrets vault, and restrict file permissions."
                            .to_owned()
                    } else {
                        format!(
                            "Immediately rotate credential `{}` and enforce least-privilege access with MFA.",
                            node.label
                        )
                    }
                }
                _ => format!(
                    "Isolate compromised asset `{}` from internal network segments, revoke active sessions/keys, and perform forensic triage.",
                    node.label
                ),
            };
            (node.label.clone(), advice)
        })
        .collect()
}

fn fallback_report_summary(state: &AppState) -> String {
    let vuln_count = state
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Vuln)
        .count();
    let cred_count = state
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Credential)
        .count();
    let compromised_count = state
        .nodes
        .iter()
        .filter(|node| node.status == NodeStatus::Compromised)
        .count();
    let total_nodes = state.nodes.len();
    let strategy = detect_strategy(state);

    format!(
        "- **Attack Surface & Exposure**: Identified {total_nodes} total assets under the `{strategy}` strategy, including {vuln_count} recorded vulnerability node(s) requiring prioritized validation.\n\
         - **Credential & Lateral Movement Risk**: Discovered {cred_count} credential artifact(s) and {compromised_count} compromised host(s) (maximum compromise depth: {}), creating risk of unauthorized privilege escalation or internal pivoting.\n\
         - **Business Impact & Priority Actions**: Exposed credentials and compromised hosts threaten sensitive data confidentiality and service availability; rotate impacted secrets, patch critical vulnerabilities, and segment internal networks immediately.",
        state.compromise_depth
    )
}

fn run_blocking_future<F, T>(future: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send,
    T: Send,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .context("creating temporary tokio runtime")?;
                    rt.block_on(future)
                })
                .join()
                .map_err(|_| anyhow!("report summary worker thread panicked"))?
        })
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("creating tokio runtime")?;
        rt.block_on(future)
    }
}

#[derive(Serialize)]
struct GenerateRequest<'a> {
    model: &'static str,
    prompt: &'a str,
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<&'static str>,
}

#[derive(Deserialize)]
struct GenerateResponse {
    response: String,
}

#[derive(Debug, Deserialize)]
struct IntelResponse {
    summary: String,
    actions: Vec<MitigationRecommendation>,
}

#[derive(Debug, Deserialize)]
struct MitigationRecommendation {
    mitigation: MitigationKind,
    target_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MitigationKind {
    PatchSoftware,
    RestrictExposure,
    DisableUnusedService,
    RotateCredentials,
    RequireMfa,
    ReviewAccessControls,
    EnableMonitoring,
    IsolateAsset,
    ReviewFinding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntelUpdate {
    pub summary: String,
    pub tasks: Vec<QueuedTask>,
}

pub fn contextualize(state: &AppState) -> Result<String> {
    let vulnerabilities = recent_vulnerabilities(state);
    let open_ports = recent_open_ports(state);
    let valid_targets: Vec<_> = vulnerabilities
        .iter()
        .chain(open_ports.iter())
        .map(|node| node.id.to_string())
        .collect();
    let vulnerabilities_json = serde_json::to_string(&vulnerabilities)
        .context("serializing recent vulnerability context")?;
    let open_ports_json =
        serde_json::to_string(&open_ports).context("serializing open-port context")?;

    Ok(format!(
        "You are assisting with defensive security review of an explicitly authorized asset \
         inventory. Summarize the current attack surface from the supplied data and recommend \
         exactly three high-impact defensive remediation actions. Do not propose exploitation, \
         credential attacks, probing, or instructions to gain access. Recommend only mitigations \
         such as patching, restricting exposure, disabling unnecessary services, rotating \
         credentials, requiring MFA, reviewing access controls, monitoring, isolating an asset, \
         or reviewing a finding.\n\
         Return only a JSON object with this shape:\n\
         {{\"summary\":\"brief factual summary\",\"actions\":[{{\"mitigation\":\"patch_software\",\
         \"target_id\":\"UUID or null\"}}]}}\n\
         Each action's mitigation must be one of: patch_software, restrict_exposure, \
         disable_unused_service, rotate_credentials, require_mfa, review_access_controls, \
         enable_monitoring, isolate_asset, review_finding. Use target_id only from this list: \
         {valid_targets_json}. Use null for an inventory-wide mitigation.\n\
         Recent vulnerabilities (newest first): {vulnerabilities_json}\n\
         Open ports (newest first): {open_ports_json}",
        valid_targets_json = serde_json::to_string(&valid_targets)?
    ))
}

pub async fn generate_actionable_intel(
    client: &OllamaClient,
    shared_state: &SharedAppState,
) -> Result<IntelUpdate> {
    let (prompt, known_nodes) = {
        let state = shared_state
            .lock()
            .map_err(|error| anyhow!("app state lock poisoned: {error}"))?;
        (contextualize(&state)?, relevant_context_nodes(&state))
    };

    let response = client.generate(&prompt).await?;
    let update = parse_recommendations(&response, &known_nodes)?;

    let mut state = shared_state
        .lock()
        .map_err(|error| anyhow!("app state lock poisoned: {error}"))?;
    for task in update.tasks.iter().cloned() {
        state.queue_task(task);
    }
    state.logs.push(LogEntry {
        level: LogLevel::Info,
        message: format!("Attack-surface summary: {}", update.summary),
    });

    Ok(update)
}

fn parse_recommendations(response: &str, known_nodes: &[Node]) -> Result<IntelUpdate> {
    let intel: IntelResponse =
        serde_json::from_str(response).context("parsing structured Ollama recommendations")?;
    let summary = intel.summary.trim();
    if summary.is_empty() || summary.chars().count() > 500 {
        bail!("Ollama recommendation summary must contain 1 to 500 characters");
    }
    if intel.actions.len() != 3 {
        bail!("Ollama must return exactly three remediation actions");
    }

    let mut tasks = Vec::with_capacity(intel.actions.len());
    for action in intel.actions {
        let (target, target_label) = match action.target_id {
            Some(target_id) => {
                let node = known_nodes
                    .iter()
                    .find(|node| node.id == target_id)
                    .ok_or_else(|| anyhow!("Ollama referenced unknown node {target_id}"))?;
                if node.kind != NodeKind::Vuln
                    && !(node.kind == NodeKind::Port && is_open_port(node))
                {
                    bail!("Ollama referenced a node outside the vulnerability/open-port context");
                }
                (Some(target_id), node.label.as_str())
            }
            None => (None, "the inventoried environment"),
        };
        let description = mitigation_description(&action.mitigation, target_label);
        tasks.push(QueuedTask::mitigation_review(description, target));
    }

    Ok(IntelUpdate {
        summary: summary.to_owned(),
        tasks,
    })
}

fn is_open_port(node: &Node) -> bool {
    let open_state = node
        .metadata
        .get("state")
        .and_then(serde_json::Value::as_str)
        .map(|state| state.eq_ignore_ascii_case("open"))
        == Some(true);
    let open_flag = node
        .metadata
        .get("open")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    open_state || open_flag
}

fn recent_vulnerabilities(state: &AppState) -> Vec<&Node> {
    state
        .nodes
        .iter()
        .rev()
        .filter(|node| node.kind == NodeKind::Vuln)
        .take(MAX_CONTEXT_ITEMS)
        .collect()
}

fn recent_open_ports(state: &AppState) -> Vec<&Node> {
    state
        .nodes
        .iter()
        .rev()
        .filter(|node| node.kind == NodeKind::Port && is_open_port(node))
        .take(MAX_CONTEXT_ITEMS)
        .collect()
}

fn relevant_context_nodes(state: &AppState) -> Vec<Node> {
    recent_vulnerabilities(state)
        .into_iter()
        .chain(recent_open_ports(state))
        .cloned()
        .collect()
}

fn mitigation_description(mitigation: &MitigationKind, target: &str) -> String {
    match mitigation {
        MitigationKind::PatchSoftware => {
            format!("Review and apply vendor security updates for {target}.")
        }
        MitigationKind::RestrictExposure => {
            format!("Restrict network access to {target} to required trusted sources.")
        }
        MitigationKind::DisableUnusedService => {
            format!("Disable {target} if the service is not required.")
        }
        MitigationKind::RotateCredentials => {
            format!("Rotate credentials associated with {target} and use managed secrets.")
        }
        MitigationKind::RequireMfa => {
            format!("Require multi-factor authentication for access to {target}.")
        }
        MitigationKind::ReviewAccessControls => {
            format!("Review and tighten access controls for {target}.")
        }
        MitigationKind::EnableMonitoring => {
            format!("Add monitoring and alerting for {target}.")
        }
        MitigationKind::IsolateAsset => {
            format!("Isolate {target} from unnecessary network segments during review.")
        }
        MitigationKind::ReviewFinding => {
            format!("Validate and review the recorded finding for {target}.")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{NodeKind, TaskKind};
    use serde_json::json;

    #[test]
    fn contextualize_includes_recent_vulnerabilities_and_only_open_ports() {
        let mut state = AppState::default();
        let mut open_port = Node::new("192.0.2.10:22", NodeKind::Port);
        open_port.metadata.insert("state".to_owned(), json!("open"));
        let mut closed_port = Node::new("192.0.2.10:80", NodeKind::Port);
        closed_port
            .metadata
            .insert("state".to_owned(), json!("closed"));
        let vulnerability = Node::new("CVE-EXAMPLE", NodeKind::Vuln);
        state.nodes.extend([open_port, closed_port, vulnerability]);

        let prompt = contextualize(&state).expect("context should serialize");

        assert!(prompt.contains("192.0.2.10:22"));
        assert!(prompt.contains("CVE-EXAMPLE"));
        assert!(!prompt.contains("192.0.2.10:80"));
    }

    #[test]
    fn parsed_actions_become_fixed_defensive_review_tasks() {
        let node = Node::new("CVE-EXAMPLE", NodeKind::Vuln);
        let response = format!(
            r#"{{"summary":"An exposed vulnerability needs review.","actions":[{{"mitigation":"restrict_exposure","target_id":"{}"}},{{"mitigation":"patch_software","target_id":"{}"}},{{"mitigation":"review_finding","target_id":"{}"}}]}}"#,
            node.id, node.id, node.id
        );

        let update = parse_recommendations(&response, &[node]).expect("valid response");

        assert_eq!(update.tasks.len(), 3);
        assert_eq!(update.tasks[0].kind, TaskKind::ReviewMitigation);
        assert!(update.tasks[0]
            .description
            .as_deref()
            .expect("description")
            .starts_with("Restrict network access"));
    }

    #[test]
    fn rejects_unknown_targets_and_unrecognized_action_types() {
        let unknown_target = Uuid::new_v4();
        let response = format!(
            r#"{{"summary":"Review needed.","actions":[{{"mitigation":"patch_software","target_id":"{unknown_target}"}},{{"mitigation":"review_finding","target_id":null}},{{"mitigation":"enable_monitoring","target_id":null}}]}}"#
        );
        assert!(parse_recommendations(&response, &[]).is_err());

        let invalid_action = r#"{"summary":"Review needed.","actions":[{"mitigation":"run_command","target_id":null},{"mitigation":"review_finding","target_id":null},{"mitigation":"enable_monitoring","target_id":null}]}"#;
        assert!(parse_recommendations(invalid_action, &[]).is_err());
    }

    #[test]
    fn suggest_next_steps_prompt_includes_windows_strategy_for_port_445() {
        let mut state = AppState {
            compromise_depth: 2,
            ..AppState::default()
        };
        state.failed_tools.insert("nuclei".to_owned());
        let mut smb_node = Node::new("10.0.0.5:445", NodeKind::Port);
        smb_node.metadata.insert("port".to_owned(), json!(445));
        state.add_node(smb_node);

        let prompt = OllamaClient::suggest_next_steps_prompt(&state).expect("prompt");
        assert!(prompt.contains("Current strategy: Windows."));
        assert!(prompt.contains("Failed tools: nuclei."));
        assert!(prompt.contains("Compromise depth: 2."));
        assert!(prompt.contains("Impacket"));
        assert!(prompt.contains("10.0.0.5:445"));
    }

    #[test]
    fn suggest_next_steps_prompt_includes_kubernetes_strategy_for_port_6443() {
        let mut state = AppState::default();
        let mut k8s_node = Node::new("10.0.0.8:6443", NodeKind::Port);
        k8s_node.metadata.insert("port".to_owned(), json!(6443));
        state.add_node(k8s_node);

        let prompt = OllamaClient::suggest_next_steps_prompt(&state).expect("prompt");
        assert!(prompt.contains("Current strategy: Kubernetes."));
        assert!(prompt.contains("Failed tools: none."));
        assert!(prompt.contains("Compromise depth: 0."));
        assert!(prompt.contains("kubectl"));
    }

    #[test]
    fn suggest_next_steps_prompt_disables_failed_nmap_tool() {
        let mut state = AppState::default();
        state.failed_tools.insert("nmap".to_owned());

        let prompt = OllamaClient::suggest_next_steps_prompt(&state).expect("prompt");

        assert!(prompt.contains("Failed tools: nmap."));
        assert!(prompt.contains("Do not suggest or rely on failed/disabled tools: nmap."));
    }

    #[test]
    fn report_summary_prompt_contains_required_instruction_and_state_json() {
        let mut state = AppState::default();
        state.add_node(Node::new("CVE-2025-0001", NodeKind::Vuln));

        let prompt = build_report_summary_prompt(&state).expect("prompt");
        assert!(prompt.starts_with(
            "Summarize the following penetration test findings in 3 bullet points. Focus on critical risks and business impact."
        ));
        assert!(prompt.contains("CVE-2025-0001"));
    }
}
