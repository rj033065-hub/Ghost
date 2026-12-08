use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::strategy::Strategy;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Domain,
    Ip,
    Port,
    Service,
    Vuln,
    Credential,
    InternalNet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    Discovered,
    Scanning,
    Exploited,
    Compromised,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: Uuid,
    pub label: String,
    pub kind: NodeKind,
    pub status: NodeStatus,
    pub metadata: HashMap<String, Value>,
}

impl Node {
    pub fn new(label: impl Into<String>, kind: NodeKind) -> Self {
        Self {
            id: Uuid::new_v4(),
            label: label.into(),
            kind,
            status: NodeStatus::Discovered,
            metadata: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub source: Uuid,
    pub target: Uuid,
    pub relationship: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    RunNmap,
    RunNuclei,
    ReviewMitigation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Queued,
    Running,
    Completed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedTask {
    pub id: Uuid,
    pub kind: TaskKind,
    pub status: TaskStatus,
    pub target: Option<Uuid>,
    pub description: Option<String>,
}

impl QueuedTask {
    pub fn new(kind: TaskKind, target: Option<Uuid>) -> Self {
        Self {
            id: Uuid::new_v4(),
            kind,
            status: TaskStatus::Queued,
            target,
            description: None,
        }
    }

    pub fn mitigation_review(description: impl Into<String>, target: Option<Uuid>) -> Self {
        Self {
            id: Uuid::new_v4(),
            kind: TaskKind::ReviewMitigation,
            status: TaskStatus::Queued,
            target,
            description: Some(description.into()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct AppState {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub tasks: Vec<QueuedTask>,
    pub logs: Vec<LogEntry>,
    #[serde(default)]
    pub compromise_depth: u8,
    #[serde(default)]
    pub failed_tools: HashSet<String>,
    #[serde(default)]
    pub strategy: Strategy,
}

pub type SharedAppState = Arc<Mutex<AppState>>;

impl AppState {
    pub fn shared() -> SharedAppState {
        Arc::new(Mutex::new(Self::default()))
    }

    pub fn add_node(&mut self, node: Node) -> Uuid {
        let id = node.id;
        self.nodes.push(node);
        id
    }

    pub fn update_node_status(&mut self, node_id: Uuid, status: NodeStatus) -> Result<()> {
        let node = self
            .nodes
            .iter_mut()
            .find(|node| node.id == node_id)
            .ok_or_else(|| anyhow!("node {node_id} was not found"))?;
        node.status = status;
        Ok(())
    }

    pub fn queue_task(&mut self, task: QueuedTask) -> Uuid {
        let id = task.id;
        self.tasks.push(task);
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_node_and_updates_its_status() {
        let mut state = AppState::default();
        let id = state.add_node(Node::new("example.org", NodeKind::Domain));

        state
            .update_node_status(id, NodeStatus::Scanning)
            .expect("node should exist");

        assert_eq!(state.nodes[0].status, NodeStatus::Scanning);
    }

    #[test]
    fn update_for_missing_node_returns_error() {
        let mut state = AppState::default();

        assert!(state
            .update_node_status(Uuid::new_v4(), NodeStatus::Scanning)
            .is_err());
    }

    #[test]
    fn queues_task_with_queued_status() {
        let mut state = AppState::default();
        let id = state.queue_task(QueuedTask::new(TaskKind::RunNmap, None));

        assert_eq!(state.tasks[0].id, id);
        assert_eq!(state.tasks[0].status, TaskStatus::Queued);
    }

    #[test]
    fn app_state_round_trips_through_json() {
        let mut state = AppState::default();
        let node_id = state.add_node(Node::new("example.org", NodeKind::Domain));
        state.queue_task(QueuedTask::mitigation_review(
            "Review access controls for example.org.",
            Some(node_id),
        ));

        let json = serde_json::to_string(&state).expect("state should serialize");
        let decoded: AppState =
            serde_json::from_str(&json).expect("serialized state should deserialize");

        assert_eq!(decoded.nodes, state.nodes);
        assert_eq!(decoded.tasks, state.tasks);
    }
}
