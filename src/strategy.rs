use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::state::{AppState, Node, NodeKind};

/// High-level operational strategy inferred from discovered environment artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    #[default]
    Generic,
    Windows,
    Kubernetes,
    Linux,
}

impl Strategy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "Generic",
            Self::Windows => "Windows",
            Self::Kubernetes => "Kubernetes",
            Self::Linux => "Linux",
        }
    }
}

impl fmt::Display for Strategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detects the active [`Strategy`] by inspecting nodes in [`AppState`].
pub fn detect_strategy(state: &AppState) -> Strategy {
    if state.nodes.iter().any(is_windows_node) {
        Strategy::Windows
    } else if state.nodes.iter().any(is_kubernetes_node) {
        Strategy::Kubernetes
    } else {
        Strategy::Generic
    }
}

fn is_windows_node(node: &Node) -> bool {
    let has_windows_os = node
        .metadata
        .get("os")
        .and_then(Value::as_str)
        .is_some_and(|os| {
            let normalized = os.trim().to_ascii_lowercase();
            normalized == "windows" || normalized.contains("windows")
        });

    has_windows_os || node_has_port(node, 445)
}

fn is_kubernetes_node(node: &Node) -> bool {
    node_has_port(node, 6443)
}

fn node_has_port(node: &Node, target_port: u16) -> bool {
    if let Some(port_value) = node.metadata.get("port") {
        if parse_port_value(port_value) == Some(target_port) {
            return true;
        }
    }

    if node.kind == NodeKind::Port && parse_port_from_label(&node.label) == Some(target_port) {
        return true;
    }

    false
}

fn parse_port_value(value: &Value) -> Option<u16> {
    match value {
        Value::Number(num) => num.as_u64().and_then(|port| u16::try_from(port).ok()),
        Value::String(text) => parse_port_token(text),
        _ => None,
    }
}

fn parse_port_from_label(label: &str) -> Option<u16> {
    let trimmed = label.trim();
    let candidate = trimmed
        .rsplit_once(':')
        .map_or(trimmed, |(_, port)| port.trim());
    parse_port_token(candidate)
}

fn parse_port_token(raw: &str) -> Option<u16> {
    let token = raw.trim().split('/').next()?.trim();
    token.parse::<u16>().ok()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn detect_strategy_returns_windows_for_port_445_or_os_windows() {
        let mut port_state = AppState::default();
        let mut port_node = Node::new("10.0.0.10:445", NodeKind::Port);
        port_node.metadata.insert("port".to_owned(), json!(445));
        port_state.add_node(port_node);
        assert_eq!(detect_strategy(&port_state), Strategy::Windows);

        let mut os_state = AppState::default();
        let mut os_node = Node::new("dc01", NodeKind::Ip);
        os_node.metadata.insert("os".to_owned(), json!("windows"));
        os_state.add_node(os_node);
        assert_eq!(detect_strategy(&os_state), Strategy::Windows);
    }

    #[test]
    fn detect_strategy_returns_kubernetes_for_port_6443() {
        let mut state = AppState::default();
        let mut node = Node::new("k8s-api", NodeKind::Service);
        node.metadata.insert("port".to_owned(), json!(6443));
        state.add_node(node);
        assert_eq!(detect_strategy(&state), Strategy::Kubernetes);
    }

    #[test]
    fn detect_strategy_returns_generic_otherwise() {
        let mut state = AppState::default();
        state.add_node(Node::new("10.0.0.20:80", NodeKind::Port));
        assert_eq!(detect_strategy(&state), Strategy::Generic);
    }
}
