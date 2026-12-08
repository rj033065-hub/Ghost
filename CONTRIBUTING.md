# Contributing to GHOST

Thank you for your interest in contributing to **GHOST**!

## Development Setup

1. Install stable Rust and Cargo via [rustup](https://rustup.rs/).
2. Run the verification suite before opening a PR:

```sh
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all
cargo test
```

You can also use `make` (`make test`, `make clippy`, `make fmt`) or `just` (`just test`, `just clippy`, `just demo`).

## Architecture Overview

- `src/state.rs` — Shared `AppState` graph (`nodes`, `edges`, `tasks`, `logs`, `failed_tools`, `compromise_depth`, `strategy`).
- `src/strategy.rs` — Environment strategy detection (`detect_strategy`).
- `src/tasks.rs` — Core `Task` trait (`fn execute(&self, state: SharedAppState) -> anyhow::Result<()>`).
- `src/tools/swarm.rs` — Adaptive `Swarm` orchestrator and `ToolHealth` tracking.
- `src/tools/post_exploit.rs` — `PostExploitRunner`, `CredHunter`, and `PivotSubnet`.
- `src/llm/mod.rs` — Local Ollama client, prompt builders, and executive summary fallback.
- `src/reporting/mod.rs` — Evidence locker (`save_evidence`) and Markdown report generation (`generate_markdown_report`).
- `src/ui/` — Ratatui TUI panels, Ghost Mode status bar, and parent-child graph layout.

## Adding a New Tool to the Swarm

1. **Implement the `Task` trait** (in `src/tools/swarm.rs` or a dedicated module under `src/tools/`):

   ```rust
   use anyhow::{anyhow, Result};
   use crate::{state::{LogEntry, LogLevel, SharedAppState}, tasks::Task};

   #[derive(Debug, Default, Clone, Copy)]
   pub struct MyToolRunner;

   impl Task for MyToolRunner {
       fn execute(&self, state: SharedAppState) -> Result<()> {
           let mut guard = state
               .lock()
               .map_err(|error| anyhow!("app state lock poisoned: {error}"))?;
           guard.logs.push(LogEntry {
               level: LogLevel::Info,
               message: "MyToolRunner completed".to_owned(),
           });
           Ok(())
       }
   }
   ```

2. **Wire strategy selection in `Swarm::run`** (`src/tools/swarm.rs`):
   - Update `detect_strategy` in `src/strategy.rs` if a new environment indicator is needed.
   - Register your runner in `Swarm::run` using `self.add_runner("MyToolRunner", MyToolRunner::new())`.
   - Keep the runner name stable—`ToolHealth` uses that name as the key in `AppState::failed_tools` to disable broken tools and notify the LLM prompt.

3. **Respect safety & redaction rules**:
   - Never persist plaintext credential values into `Node::label` or `Node::metadata`; store redacted variable names with `redacted: true`.
   - Wrap file and process operations in `anyhow::Result` and return `Ok(())` with a warning log when optional mock files are absent.

4. **Add unit tests**:
   - Add tests verifying normal execution, strategy selection, and `ToolHealth` failure handling in `src/tools/swarm.rs`.
