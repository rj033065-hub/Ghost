use anyhow::{anyhow, Result};
use serde_json::json;
use tracing::{error, info, warn};

use crate::{
    state::{AppState, LogEntry, LogLevel, Node, NodeKind, SharedAppState},
    strategy::{detect_strategy, Strategy},
    tasks::Task,
};

/// Tracks tool execution failures in [`AppState::failed_tools`] for self-healing.
#[derive(Debug, Default, Clone, Copy)]
pub struct ToolHealth;

impl ToolHealth {
    pub fn is_failed(state: &AppState, tool_name: &str) -> bool {
        state.failed_tools.contains(tool_name)
    }

    pub fn record_failure(state: &mut AppState, tool_name: &str, err: &anyhow::Error) {
        state.failed_tools.insert(tool_name.to_owned());
        state.logs.push(LogEntry {
            level: LogLevel::Error,
            message: format!("Tool '{tool_name}' failed and was disabled: {err}"),
        });
    }
}

/// Mock runner simulating Impacket's `secretsdump` against Windows/SMB targets.
#[derive(Debug, Default, Clone, Copy)]
pub struct ImpacketRunner;

impl ImpacketRunner {
    pub fn new() -> Self {
        Self
    }
}

impl Task for ImpacketRunner {
    fn execute(&self, state: SharedAppState) -> Result<()> {
        let mut guard = state
            .lock()
            .map_err(|error| anyhow!("app state lock poisoned: {error}"))?;

        let mut cred = Node::new(
            "secretsdump:Administrator@SAM",
            NodeKind::Credential,
        );
        cred.metadata
            .insert("tool".to_owned(), json!("impacket-secretsdump"));
        cred.metadata.insert("protocol".to_owned(), json!("smb"));
        cred.metadata.insert("simulated".to_owned(), json!(true));
        guard.add_node(cred);

        info!("ImpacketRunner simulated secretsdump");
        guard.logs.push(LogEntry {
            level: LogLevel::Info,
            message: "ImpacketRunner: simulated secretsdump against Windows/SMB environment"
                .to_owned(),
        });

        Ok(())
    }
}

/// Mock runner simulating `kubectl get pods` enumeration against Kubernetes targets.
#[derive(Debug, Default, Clone, Copy)]
pub struct KubeHunterRunner;

impl KubeHunterRunner {
    pub fn new() -> Self {
        Self
    }
}

impl Task for KubeHunterRunner {
    fn execute(&self, state: SharedAppState) -> Result<()> {
        let mut guard = state
            .lock()
            .map_err(|error| anyhow!("app state lock poisoned: {error}"))?;

        let mut pod_service = Node::new("kube-system/coredns", NodeKind::Service);
        pod_service
            .metadata
            .insert("tool".to_owned(), json!("kube-hunter"));
        pod_service
            .metadata
            .insert("command".to_owned(), json!("kubectl get pods"));
        pod_service
            .metadata
            .insert("simulated".to_owned(), json!(true));
        guard.add_node(pod_service);

        info!("KubeHunterRunner simulated kubectl get pods");
        guard.logs.push(LogEntry {
            level: LogLevel::Info,
            message: "KubeHunterRunner: simulated kubectl get pods in Kubernetes environment"
                .to_owned(),
        });

        Ok(())
    }
}

/// Coordinates environment-specific runners based on the detected [`Strategy`].
#[derive(Default)]
pub struct Swarm {
    runners: Vec<Box<dyn Task + Send + Sync>>,
    runner_names: Vec<&'static str>,
}

impl Swarm {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_runner<T>(&mut self, name: &'static str, runner: T)
    where
        T: Task + Send + Sync + 'static,
    {
        if !self.runner_names.contains(&name) {
            self.runner_names.push(name);
            self.runners.push(Box::new(runner));
        }
    }

    pub fn runners(&self) -> &[&'static str] {
        &self.runner_names
    }

    /// Detects the active [`Strategy`], attaches environment-appropriate runners, and executes them.
    pub fn run(&mut self, state: SharedAppState) -> Result<()> {
        let strategy = {
            let mut guard = state
                .lock()
                .map_err(|error| anyhow!("app state lock poisoned: {error}"))?;
            let detected = detect_strategy(&guard);
            guard.strategy = detected;
            guard.logs.push(LogEntry {
                level: LogLevel::Info,
                message: format!("Swarm detected environment strategy: {detected}"),
            });
            detected
        };

        match strategy {
            Strategy::Windows => self.add_runner("ImpacketRunner", ImpacketRunner::new()),
            Strategy::Kubernetes => self.add_runner("KubeHunterRunner", KubeHunterRunner::new()),
            Strategy::Linux | Strategy::Generic => {}
        }

        for (name, runner) in self.runner_names.iter().zip(&self.runners) {
            let is_failed = {
                let guard = state
                    .lock()
                    .map_err(|error| anyhow!("app state lock poisoned: {error}"))?;
                ToolHealth::is_failed(&guard, name)
            };

            if is_failed {
                warn!(tool = %name, "skipping previously failed tool");
                let mut guard = state
                    .lock()
                    .map_err(|error| anyhow!("app state lock poisoned: {error}"))?;
                guard.logs.push(LogEntry {
                    level: LogLevel::Warn,
                    message: format!("Skipping tool '{name}': marked in failed_tools"),
                });
                continue;
            }

            if let Err(err) = runner.execute(state.clone()) {
                error!(tool = %name, error = %err, "swarm tool failed");
                let mut guard = state
                    .lock()
                    .map_err(|error| anyhow!("app state lock poisoned: {error}"))?;
                ToolHealth::record_failure(&mut guard, name, &err);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;

    #[test]
    fn swarm_run_selects_impacket_runner_for_windows_strategy() {
        let state = AppState::shared();
        {
            let mut guard = state.lock().expect("lock");
            let mut node = Node::new("10.0.0.15:445", NodeKind::Port);
            node.metadata.insert("port".to_owned(), json!(445));
            guard.add_node(node);
        }

        let mut swarm = Swarm::new();
        swarm.run(state.clone()).expect("swarm run should succeed");

        assert_eq!(swarm.runners(), &["ImpacketRunner"]);
        let guard = state.lock().expect("lock");
        assert_eq!(guard.strategy, Strategy::Windows);
        assert!(guard
            .nodes
            .iter()
            .any(|node| node.kind == NodeKind::Credential && node.label.contains("secretsdump")));
        assert!(guard
            .logs
            .iter()
            .any(|entry| entry.message.contains("secretsdump")));
    }

    #[test]
    fn swarm_run_selects_kube_hunter_runner_for_kubernetes_strategy() {
        let state = AppState::shared();
        {
            let mut guard = state.lock().expect("lock");
            let mut node = Node::new("10.0.0.20:6443", NodeKind::Port);
            node.metadata.insert("port".to_owned(), json!(6443));
            guard.add_node(node);
        }

        let mut swarm = Swarm::new();
        swarm.run(state.clone()).expect("swarm run should succeed");

        assert_eq!(swarm.runners(), &["KubeHunterRunner"]);
        let guard = state.lock().expect("lock");
        assert_eq!(guard.strategy, Strategy::Kubernetes);
        assert!(guard
            .nodes
            .iter()
            .any(|node| node.kind == NodeKind::Service && node.label == "kube-system/coredns"));
        assert!(guard
            .logs
            .iter()
            .any(|entry| entry.message.contains("kubectl get pods")));
    }

    #[test]
    fn swarm_run_keeps_generic_empty_when_no_special_strategy_detected() {
        let state = AppState::shared();
        {
            let mut guard = state.lock().expect("lock");
            guard.add_node(Node::new("10.0.0.30:80", NodeKind::Port));
        }

        let mut swarm = Swarm::new();
        swarm.run(state.clone()).expect("swarm run should succeed");

        assert!(swarm.runners().is_empty());
        assert_eq!(state.lock().expect("lock").strategy, Strategy::Generic);
    }

    #[test]
    fn swarm_tracks_failed_tools_and_skips_them_on_subsequent_runs() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct FailingTool {
            attempts: Arc<AtomicUsize>,
        }

        impl Task for FailingTool {
            fn execute(&self, _state: SharedAppState) -> Result<()> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                anyhow::bail!("simulated tool crash")
            }
        }

        struct HealthyTool;

        impl Task for HealthyTool {
            fn execute(&self, state: SharedAppState) -> Result<()> {
                state.lock().expect("lock").logs.push(LogEntry {
                    level: LogLevel::Info,
                    message: "HealthyTool completed".to_owned(),
                });
                Ok(())
            }
        }

        let state = AppState::shared();
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut swarm = Swarm::new();
        swarm.add_runner(
            "BrokenTool",
            FailingTool {
                attempts: attempts.clone(),
            },
        );
        swarm.add_runner("HealthyTool", HealthyTool);

        swarm.run(state.clone()).expect("swarm should self-heal");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        {
            let guard = state.lock().expect("lock");
            assert!(guard.failed_tools.contains("BrokenTool"));
            assert!(guard
                .logs
                .iter()
                .any(|entry| entry.level == LogLevel::Error && entry.message.contains("BrokenTool")));
            assert!(guard
                .logs
                .iter()
                .any(|entry| entry.message == "HealthyTool completed"));
        }

        swarm
            .run(state.clone())
            .expect("second swarm run should skip failed tool");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }
}
