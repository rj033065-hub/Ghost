# GHOST: An Autonomous Pentest Orchestrator

```text
   _____ _    _ ____  _____ _______
  / ____| |  | / __ \ / ____|__   __|
 | |  __| |__| | |  | | (___    | |
 | | |_ |  __  | |  | |\___ \   | |
 | |__| | |  | | |__| |____) |  | |
  \_____|_|  |_|\____/|_____/   |_|
```

![GHOST TUI in action](assets/ghost-tui-demo.gif)

> **Traditional scanners tell you what is open. `ghost` tells you what to do next.**

`ghost` is a terminal-based, AI-driven penetration testing orchestrator that automates the kill chain. It runs adaptive reconnaissance swarms, pivots through compromised hosts, and uses a local LLM (Ollama) to contextualize findings and suggest the next 3 most impactful actions.

## Key Features

- **Adaptive Swarm:** Detects `Windows`, `Kubernetes`, `Linux`, or `Generic` environments and adapts active runners (`ImpacketRunner`, `KubeHunterRunner`).
- **Lateral Movement:** Automatically pivots through compromised hosts (`PivotSubnet`) to expand internal subnets into target `Ip` nodes and queue `NmapTask` scans.
- **Redacted Credential Harvesting:** Extracts variable and constant names from `.env`, `wp-config.php`, and `authorized_keys` (`CredHunter` / `HarvestCreds`) with `redacted: true`—without leaking secret values.
- **Self-Healing:** Tracks failing tools in `failed_tools`, disables broken tools on a 10-second `Tick` loop, and updates the LLM prompt context so it stops relying on failed tools.
- **Ghost Mode:** Run unattended in the background (`--ghost`) with a minimal TUI status bar, `d` / `Ctrl+Z` detach, and persistent logging to `./ghost.log`.

## Try the Demo

```sh
cargo run -- --demo
```

---

## Installation

### Prerequisites

- **Rust & Cargo (stable):** Install via [rustup](https://rustup.rs/):
  ```sh
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  ```
- **Ollama (optional, for local LLM inference):** Install [Ollama](https://ollama.com/), start the service, and pull `llama3`:
  ```sh
  ollama pull llama3
  ```
  GHOST connects to `http://localhost:11434/api/generate`. If Ollama is not running, report generation falls back to a deterministic offline summary.
- **Optional tools:**
  - `make` or [`just`](https://github.com/casey/just) (`just demo`, `just test`, `just clippy`).
  - `xwd` (Linux) or `screencapture` (macOS) for evidence graph snapshots (Windows saves `graph.json` instead).

### Build & Verify

```sh
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all
cargo test
```

---

## How It Works

### 1. Swarm & Adaptive Strategy (`src/strategy.rs`, `src/tools/swarm.rs`)

- **`detect_strategy`** inspects `AppState` nodes (`port: 445` / `os: windows` -> `Windows`, `port: 6443` -> `Kubernetes`, otherwise `Generic`).
- **`Swarm::run`** adapts active runners to the detected strategy (`ImpacketRunner` for Windows `secretsdump` simulation; `KubeHunterRunner` for Kubernetes `kubectl get pods` simulation).
- **`ToolHealth`** skips any runner in `AppState::failed_tools` and records new failures with `LogLevel::Error` instead of crashing the swarm. A 10-second `Tick` handler in `src/main.rs` monitors `failed_tools` and logs disabled tools.

### 2. LLM Integration (`src/llm/mod.rs`)

- **`OllamaClient`** connects to local Ollama (`llama3`):
  - `contextualize` & `generate_actionable_intel`: Produces typed defensive mitigation review tasks (`TaskKind::ReviewMitigation`).
  - `suggest_next_steps`: Includes `Strategy`, `failed_tools`, and `compromise_depth` in the prompt so recommendations adapt to the environment and skip failed tools.
  - `generate_report_summary`: Generates a 3-bullet executive summary focused on critical risks and business impact (with offline deterministic fallback).

### 3. Post-Exploitation Engine (`src/tools/post_exploit.rs`)

- **`CredHunter` / `HarvestCreds`**: Scans `authorized_keys`, `.env`, and `wp-config.php`, using `^([A-Z_]+)=.*$` and `define\('([A-Z_]+)',.*\);` to extract key/constant names only (`variables: Vec<String>`, `redacted: true`).
- **`PivotSubnet`**: Expands `internal_subnet` via `cidr`, creates `NodeKind::Ip` nodes tagged with `{ parent, proxy }`, adds parent-child edges rendered in `src/ui/graph.rs`, and queues `NmapTask`s.

### 4. Evidence Locker & Reporting (`src/reporting/mod.rs`)

- **`save_evidence`** writes Nmap XML, Nuclei JSON, and `graph.json` (plus platform screen capture where supported) under `./evidence/<target>/<timestamp>/`.
- **`generate_markdown_report`** writes `./report.md` with **Executive Summary**, **Scope & Methodology**, **Findings**, **Attack Path**, and **Remediation**.

---

## Safety

- **Sandboxed Mock Execution:** `CredHunter`, `HarvestCreds`, `ImpacketRunner`, and `KubeHunterRunner` operate on local mock directories (`./mock_ssh`, `./mock_http`) and simulated outputs without launching live exploitation subprocesses.
- **Redacted Secret Handling:** Only variable and constant names (`redacted: true`) are stored in `Credential` nodes—never plaintext passwords or API keys.
- **Graceful Error Handling:** File reads are wrapped in `anyhow::Result`; missing mock files log warnings and return `Ok(())`, and CIDR expansion is capped at 65,536 hosts.
- **`--safe` Flag:** Reserved for enforcing strict simulation-only mode (use `--demo` today for offline mock execution; `--safe` is not yet wired as a separate CLI flag in `src/main.rs`).

---

## Usage

### Target a Host in the TUI

```sh
cargo run -- target localhost
```

**Keybindings:**
- `l` / `g` / `i` — Focus **Logs**, **Graph**, or **Actionable Intel** panel
- `r` — Generate LLM summary, save evidence to `./evidence/`, and write `./report.md`
- `q` or `Esc` — Quit

### Ghost Mode (`--ghost`)

Runs with a minimized status bar (target, active tools, and last finding) and writes all logs to `./ghost.log`. Press `d` or `Ctrl+Z` to detach into the background:

```sh
cargo run -- --ghost
```

### Demo Mode (`--demo`)

Runs an offline penetration test against local mock services, saves evidence, generates `./report.md`, and opens it in the default browser:

```sh
cargo run -- --demo
```

### Report on Exit (`--report`)

Generates evidence and `./report.md` automatically when exiting the TUI:

```sh
cargo run -- --report
```

---

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and instructions on adding new Swarm tools. Licensed under the [MIT License](LICENSE).
