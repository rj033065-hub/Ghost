use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::{self, Stdout, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use crossterm::{
    event::{
        self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
        MouseEventKind,
    },
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use serde_json::json;

pub mod llm;
pub mod reporting;
pub mod state;
pub mod strategy;
pub mod tasks;
pub mod tools;
pub mod ui;

use state::{AppState, LogEntry, LogLevel, Node, NodeKind, NodeStatus, SharedAppState};
use strategy::detect_strategy;
use tasks::Task;
use tools::{
    post_exploit::{CredHunter, PivotSubnet},
    swarm::Swarm,
};
use ui::Ui;

const TICK_INTERVAL: Duration = Duration::from_secs(10);
const GHOST_LOG_PATH: &str = "./ghost.log";

#[derive(Debug, Parser)]
#[command(name = "ghost", version, about = "A terminal interface for Ghost")]
struct Args {
    /// Generate evidence and ./report.md upon exiting
    #[arg(long)]
    report: bool,

    /// Run in Ghost Mode (minimized status bar, detachable background execution, ./ghost.log)
    #[arg(long)]
    ghost: bool,

    /// Run an offline demonstration pentest against mock localhost services and open report.md
    #[arg(long)]
    demo: bool,

    /// Internal detached background worker mode
    #[arg(long, hide = true)]
    ghost_worker: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum Commands {
    /// Target a host, IP, or domain in the TUI
    Target {
        /// Hostname or IP address to target
        target: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopOutcome {
    Quit,
    Detached,
}

fn main() -> Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(io::sink)
        .init();

    let state = AppState::shared();

    if args.demo {
        state
            .lock()
            .map_err(|error| anyhow::anyhow!("app state lock poisoned: {error}"))?
            .logs
            .push(LogEntry {
                level: LogLevel::Info,
                message: "Ghost demo mode started".to_owned(),
            });
        let report_path = run_demo_pipeline(
            &state,
            Path::new("."),
            Path::new("./report.md"),
        )?;
        open_in_default_browser(&report_path);
        println!("Demo report generated at {}", report_path.display());
        return Ok(());
    }

    if args.ghost_worker {
        return run_ghost_background_loop(state, Path::new(GHOST_LOG_PATH), None);
    }

    {
        let mut guard = state
            .lock()
            .map_err(|error| anyhow::anyhow!("app state lock poisoned: {error}"))?;
        if let Some(Commands::Target { ref target }) = args.command {
            let kind = if target.parse::<std::net::IpAddr>().is_ok() {
                NodeKind::Ip
            } else {
                NodeKind::Domain
            };
            guard.add_node(Node::new(target.clone(), kind));
            guard.logs.push(LogEntry {
                level: LogLevel::Info,
                message: format!("Added initial target: {target}"),
            });
        }
        guard.logs.push(LogEntry {
            level: LogLevel::Info,
            message: if args.ghost {
                "Ghost started in Ghost Mode".to_owned()
            } else {
                "Ghost started".to_owned()
            },
        });
    }

    if args.ghost {
        if enable_raw_mode().is_err() {
            return run_ghost_background_loop(state, Path::new(GHOST_LOG_PATH), None);
        }
    } else {
        enable_raw_mode()?;
    }

    let mut stdout = io::stdout();
    if let Err(error) = execute!(stdout, EnterAlternateScreen, EnableMouseCapture) {
        let _ = disable_raw_mode();
        return Err(error.into());
    }

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = match Terminal::new(backend) {
        Ok(terminal) => terminal,
        Err(error) => {
            let _ = restore_terminal(&mut io::stdout());
            return Err(error.into());
        }
    };

    let ui = Ui::default().with_ghost_mode(args.ghost);
    let ghost_log_path = args.ghost.then_some(Path::new(GHOST_LOG_PATH));
    let app_result = run_app(&mut terminal, state.clone(), ui, ghost_log_path);
    let restore_result = restore_terminal(terminal.backend_mut());
    terminal.show_cursor()?;
    restore_result?;

    let outcome = app_result?;
    if outcome == LoopOutcome::Detached {
        spawn_detached_ghost_worker()?;
        println!("Ghost Mode detached; running in background and logging to {GHOST_LOG_PATH}");
        return Ok(());
    }

    if args.report {
        generate_full_report(&state)?;
    }

    Ok(())
}

fn run_app(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    state: SharedAppState,
    mut ui: Ui,
    ghost_log_path: Option<&Path>,
) -> Result<LoopOutcome> {
    let mut last_tick = Instant::now();
    let mut reported_failed_tools = HashSet::new();
    let mut flushed_log_count = 0usize;

    loop {
        {
            let state_guard = state
                .lock()
                .map_err(|error| anyhow::anyhow!("app state lock poisoned: {error}"))?;
            if let Some(path) = ghost_log_path {
                flush_logs_to_file(path, &state_guard.logs, &mut flushed_log_count)?;
            }
            terminal.draw(|frame| ui.draw(frame, &state_guard))?;
        }

        if last_tick.elapsed() >= TICK_INTERVAL {
            handle_tick(&state, &mut reported_failed_tools)?;
            last_tick = Instant::now();
        }

        if event::poll(Duration::from_millis(100))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    let is_detach = ui.is_ghost_mode()
                        && (key.code == KeyCode::Char('d')
                            || (key.code == KeyCode::Char('z')
                                && key.modifiers.contains(KeyModifiers::CONTROL)));
                    if is_detach {
                        let mut guard = state.lock().map_err(|lock_err| {
                            anyhow::anyhow!("app state lock poisoned: {lock_err}")
                        })?;
                        guard.logs.push(LogEntry {
                            level: LogLevel::Info,
                            message: "Detaching Ghost Mode to background worker".to_owned(),
                        });
                        if let Some(path) = ghost_log_path {
                            flush_logs_to_file(path, &guard.logs, &mut flushed_log_count)?;
                        }
                        return Ok(LoopOutcome::Detached);
                    }

                    if key.code == KeyCode::Char('r') {
                        if let Err(error) = generate_full_report(&state) {
                            let mut guard = state.lock().map_err(|lock_err| {
                                anyhow::anyhow!("app state lock poisoned: {lock_err}")
                            })?;
                            guard.logs.push(LogEntry {
                                level: LogLevel::Error,
                                message: format!("Failed to generate report: {error}"),
                            });
                        }
                    } else if ui.handle_key(key.code) {
                        if let Some(path) = ghost_log_path {
                            let guard = state.lock().map_err(|lock_err| {
                                anyhow::anyhow!("app state lock poisoned: {lock_err}")
                            })?;
                            flush_logs_to_file(path, &guard.logs, &mut flushed_log_count)?;
                        }
                        return Ok(LoopOutcome::Quit);
                    }
                }
                Event::Mouse(mouse) => {
                    ui.handle_mouse(mouse.column, mouse.row);
                    if let MouseEventKind::Down(_) = mouse.kind {
                        tracing::debug!(column = mouse.column, row = mouse.row, "mouse click");
                    }
                }
                _ => {}
            }
        }
    }
}

fn handle_tick(state: &SharedAppState, reported_failed_tools: &mut HashSet<String>) -> Result<()> {
    let mut guard = state
        .lock()
        .map_err(|error| anyhow::anyhow!("app state lock poisoned: {error}"))?;

    let mut newly_failed: Vec<String> = guard
        .failed_tools
        .iter()
        .filter(|tool| !reported_failed_tools.contains(*tool))
        .cloned()
        .collect();
    newly_failed.sort_unstable();

    for tool in newly_failed {
        reported_failed_tools.insert(tool.clone());
        guard.logs.push(LogEntry {
            level: LogLevel::Warn,
            message: format!("Tool {tool} disabled due to repeated failures."),
        });
    }

    Ok(())
}

fn flush_logs_to_file(
    path: &Path,
    logs: &[LogEntry],
    flushed_count: &mut usize,
) -> Result<()> {
    if *flushed_count >= logs.len() {
        return Ok(());
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating log directory {}", parent.display()))?;
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening ghost log file {}", path.display()))?;

    for entry in &logs[*flushed_count..] {
        writeln!(file, "[{}] {}", log_level_label(entry.level), entry.message)
            .with_context(|| format!("writing to ghost log file {}", path.display()))?;
    }
    *flushed_count = logs.len();
    Ok(())
}

fn log_level_label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Info => "INFO",
        LogLevel::Warn => "WARN",
        LogLevel::Error => "ERROR",
        LogLevel::Critical => "CRIT",
    }
}

fn run_ghost_background_loop(
    state: SharedAppState,
    log_path: &Path,
    max_ticks: Option<usize>,
) -> Result<()> {
    let mut reported_failed = HashSet::new();
    let mut flushed_count = 0usize;
    {
        let mut guard = state
            .lock()
            .map_err(|error| anyhow::anyhow!("app state lock poisoned: {error}"))?;
        guard.logs.push(LogEntry {
            level: LogLevel::Info,
            message: "Ghost background worker active".to_owned(),
        });
        flush_logs_to_file(log_path, &guard.logs, &mut flushed_count)?;
    }

    let mut ticks = 0usize;
    loop {
        if let Some(limit) = max_ticks {
            if ticks >= limit {
                break;
            }
        }
        std::thread::sleep(TICK_INTERVAL);
        handle_tick(&state, &mut reported_failed)?;
        let guard = state
            .lock()
            .map_err(|error| anyhow::anyhow!("app state lock poisoned: {error}"))?;
        flush_logs_to_file(log_path, &guard.logs, &mut flushed_count)?;
        ticks += 1;
    }

    Ok(())
}

fn spawn_detached_ghost_worker() -> Result<()> {
    let exe = std::env::current_exe().context("resolving current ghost executable")?;
    let mut cmd = Command::new(exe);
    cmd.arg("--ghost-worker")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    cmd.spawn().context("spawning detached ghost worker")?;
    Ok(())
}

fn run_demo_pipeline(
    state: &SharedAppState,
    evidence_base_dir: &Path,
    report_path: &Path,
) -> Result<PathBuf> {
    let compose_detected =
        Path::new("docker-compose.yml").exists() || Path::new("compose.yml").exists();

    let target_id = {
        let mut guard = state
            .lock()
            .map_err(|error| anyhow::anyhow!("app state lock poisoned: {error}"))?;

        let mut target = Node::new("localhost", NodeKind::Ip);
        target.status = NodeStatus::Compromised;
        target.metadata.insert("os".to_owned(), json!("windows"));
        target.metadata.insert("port".to_owned(), json!(445));
        target
            .metadata
            .insert("internal_subnet".to_owned(), json!("192.168.1.0/30"));
        target.metadata.insert(
            "environment".to_owned(),
            json!(if compose_detected {
                "docker-compose"
            } else {
                "localhost-mock"
            }),
        );
        let target_id = guard.add_node(target);

        let mut smb_port = Node::new("127.0.0.1:445", NodeKind::Port);
        smb_port.metadata.insert("port".to_owned(), json!(445));
        smb_port.metadata.insert("state".to_owned(), json!("open"));
        guard.add_node(smb_port);

        let mut http_port = Node::new("127.0.0.1:80", NodeKind::Port);
        http_port.metadata.insert("port".to_owned(), json!(80));
        http_port.metadata.insert("state".to_owned(), json!("open"));
        guard.add_node(http_port);

        let mut vuln = Node::new("CVE-2024-DEMO-SMB", NodeKind::Vuln);
        vuln.metadata.insert("tool".to_owned(), json!("nuclei"));
        guard.add_node(vuln);

        guard.compromise_depth = 1;
        guard.strategy = detect_strategy(&guard);
        guard.logs.push(LogEntry {
            level: LogLevel::Info,
            message: format!(
                "Demo mode initialized localhost target ({})",
                if compose_detected {
                    "docker-compose"
                } else {
                    "mock services"
                }
            ),
        });
        target_id
    };

    let mut swarm = Swarm::new();
    swarm.run(state.clone())?;

    CredHunter::new(target_id).execute(state.clone())?;
    PivotSubnet::new(target_id).execute(state.clone())?;

    let snapshot = {
        let guard = state
            .lock()
            .map_err(|error| anyhow::anyhow!("app state lock poisoned: {error}"))?;
        guard.clone()
    };

    let summary = llm::generate_report_summary(&snapshot)?;
    let _evidence_dir = reporting::save_evidence_in(evidence_base_dir, &snapshot, "localhost")?;
    let written = reporting::generate_markdown_report_to(report_path, &snapshot, &summary)?;

    state
        .lock()
        .map_err(|error| anyhow::anyhow!("app state lock poisoned: {error}"))?
        .logs
        .push(LogEntry {
            level: LogLevel::Info,
            message: format!("Demo report generated at {}", written.display()),
        });

    Ok(written)
}

fn open_in_default_browser(path: &Path) {
    #[cfg(target_os = "windows")]
    let result = Command::new("cmd")
        .args(["/C", "start", ""])
        .arg(path)
        .spawn();

    #[cfg(target_os = "macos")]
    let result = Command::new("open").arg(path).spawn();

    #[cfg(all(unix, not(target_os = "macos")))]
    let result = Command::new("xdg-open").arg(path).spawn();

    if let Err(error) = result {
        tracing::warn!(%error, path = %path.display(), "failed to open report in default browser");
    }
}

fn generate_full_report(state: &SharedAppState) -> Result<()> {
    let (snapshot, target) = {
        let guard = state
            .lock()
            .map_err(|error| anyhow::anyhow!("app state lock poisoned: {error}"))?;
        let target = guard
            .nodes
            .iter()
            .find(|node| {
                matches!(
                    node.kind,
                    NodeKind::Domain | NodeKind::Ip | NodeKind::Service
                )
            })
            .map_or_else(|| "ghost_session".to_owned(), |node| node.label.clone());
        (guard.clone(), target)
    };

    let llm_summary = llm::generate_report_summary(&snapshot)?;
    let _evidence_dir = reporting::save_evidence(&snapshot, &target)?;
    let _report_path = reporting::generate_markdown_report(&snapshot, &llm_summary)?;

    let mut guard = state
        .lock()
        .map_err(|error| anyhow::anyhow!("app state lock poisoned: {error}"))?;
    guard.logs.push(LogEntry {
        level: LogLevel::Info,
        message: "Report generated at ./report.md".to_owned(),
    });
    Ok(())
}

fn restore_terminal(stdout: &mut impl io::Write) -> io::Result<()> {
    disable_raw_mode()?;
    execute!(stdout, LeaveAlternateScreen, DisableMouseCapture)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::Strategy;
    use uuid::Uuid;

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

    #[test]
    fn cli_parses_report_ghost_and_demo_flags() {
        let default_args = Args::try_parse_from(["ghost"]).expect("default args");
        assert!(!default_args.report);
        assert!(!default_args.ghost);
        assert!(!default_args.demo);

        let all_args =
            Args::try_parse_from(["ghost", "--report", "--ghost", "--demo"]).expect("flags");
        assert!(all_args.report);
        assert!(all_args.ghost);
        assert!(all_args.demo);

        let target_args =
            Args::try_parse_from(["ghost", "target", "localhost"]).expect("target subcommand");
        assert_eq!(
            target_args.command,
            Some(Commands::Target {
                target: "localhost".to_owned(),
            })
        );
    }

    #[test]
    fn tick_handler_logs_disabled_failed_tools_and_flushes_ghost_log() {
        let temp = TempDir::new("tick_ghost_log");
        let log_path = temp.path.join("ghost.log");
        let state = AppState::shared();
        state
            .lock()
            .expect("lock")
            .failed_tools
            .insert("nuclei".to_owned());

        let mut reported = HashSet::new();
        handle_tick(&state, &mut reported).expect("tick should succeed");
        handle_tick(&state, &mut reported).expect("second tick should not duplicate");

        let guard = state.lock().expect("lock");
        let warn_msgs: Vec<_> = guard
            .logs
            .iter()
            .filter(|entry| entry.message == "Tool nuclei disabled due to repeated failures.")
            .collect();
        assert_eq!(warn_msgs.len(), 1);

        let mut flushed = 0usize;
        flush_logs_to_file(&log_path, &guard.logs, &mut flushed).expect("flush ghost log");
        let disk_log = fs::read_to_string(&log_path).expect("read ghost.log");
        assert!(disk_log.contains("[WARN] Tool nuclei disabled due to repeated failures."));
    }

    #[test]
    fn demo_mode_pipeline_runs_without_real_target_and_writes_report() {
        let temp = TempDir::new("demo_mode");
        let report_path = temp.path.join("report.md");
        let state = AppState::shared();

        let written = run_demo_pipeline(&state, &temp.path, &report_path)
            .expect("demo pipeline should succeed");
        assert_eq!(written, report_path);
        assert!(report_path.is_file());

        let guard = state.lock().expect("lock");
        assert_eq!(guard.strategy, Strategy::Windows);
        assert!(guard
            .nodes
            .iter()
            .any(|node| node.kind == NodeKind::Credential && node.label.contains("secretsdump")));
        assert_eq!(
            guard
                .nodes
                .iter()
                .filter(|node| node.metadata.get("proxy") == Some(&json!("localhost")))
                .count(),
            4
        );
    }
}
