use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::state::{AppState, QueuedTask, TaskKind};

pub trait Task {
    fn execute(&self, state: Arc<Mutex<AppState>>) -> anyhow::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NmapTask {
    pub target_node_id: Uuid,
}

impl NmapTask {
    pub fn new(target_node_id: Uuid) -> Self {
        Self { target_node_id }
    }
}

impl From<NmapTask> for QueuedTask {
    fn from(task: NmapTask) -> Self {
        QueuedTask::new(TaskKind::RunNmap, Some(task.target_node_id))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostExploitAction {
    CredHunter,
    HarvestCreds,
    PivotSubnet,
    CheckSMB,
    CheckK8s,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostExploitTask {
    pub target_node_id: Uuid,
    pub action: PostExploitAction,
    pub metadata: HashMap<String, String>,
}

impl Task for PostExploitTask {
    fn execute(&self, state: Arc<Mutex<AppState>>) -> anyhow::Result<()> {
        crate::tools::post_exploit::PostExploitRunner::new().execute(self, state)
    }
}
