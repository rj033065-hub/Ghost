# GHOST

GHOST is a Rust terminal application for recording a target, viewing an asset graph, and producing a Markdown report. Its current tool runners and demo findings are simulated: it does **not** run Nmap, Nuclei, Impacket, or other scanners against a target. The `target` command only records the supplied host in the application state.

GHOST can optionally use a local Ollama service at `http://localhost:11434` to generate report summaries. If Ollama is unavailable, report summaries use a deterministic offline fallback.

> Only use security tools and test data you are authorized to handle. Treat generated findings and demo data as illustrative, not as results from a real scan.

## Requirements

- Git
- Rust stable and Cargo (installed with rustup)
- A native C/C++ toolchain for your platform, required by some Rust dependencies when building from source
- Optional: [Ollama](https://ollama.com/) with the `llama3` model for local AI-generated report summaries

### Windows (PowerShell)

1. Install Git if it is not already available.
2. Install Rust using the Windows installer from [rustup.rs](https://rustup.rs/). Do not run the Unix `curl | sh` installer in PowerShell.
3. If Rust reports that the linker or Windows SDK is missing, install Visual Studio Build Tools with the **Desktop development with C++** workload.
4. Open a new PowerShell window and install GHOST from the repository:

```powershell
cargo install --git https://github.com/rj033065-hub/Ghost.git --locked
```

If PowerShell cannot find `cargo` or `ghost`, reopen the terminal after installation. Rustup normally adds `$env:USERPROFILE\.cargo\bin` to `PATH`; if needed, add that directory to your user `PATH`.

### Linux

On Debian or Ubuntu, install Git and the native build tools first:

```sh
sudo apt update
sudo apt install -y build-essential curl git
```

Install Rust with rustup, load Cargo into the current shell, and install GHOST:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"
cargo install --git https://github.com/rj033065-hub/Ghost.git --locked
```

On other Linux distributions, install the equivalent C compiler, linker, Git, and curl packages before building. If `ghost` is not found after installation, ensure `$HOME/.cargo/bin` is on your `PATH` and open a new shell.

### Install from a local checkout

If you have already cloned the repository, run this from its root instead:

```sh
cargo install --path . --locked
```

In PowerShell, the same Cargo command works. To update a Git-based installation, run the `cargo install --git ... --locked --force` command again. To update a local-checkout installation, pull the latest source and rerun `cargo install --path . --locked --force`.

## Verify and run

```sh
ghost --version
ghost --help
```

To open the TUI with a recorded target:

```sh
ghost target localhost
```

This does not initiate a network scan. In the TUI, use `l`, `g`, and `i` to focus the Logs, Graph, and Actionable Intel panels; press `r` to generate a report; press `q` or `Esc` to quit.

### Offline demo

The demo creates `report.md` and an `evidence/` directory in the current working directory, and attempts to open the report in your default browser. Run it from a new directory if you do not want those files mixed with or overwriting files in your current directory.

PowerShell:

```powershell
$demoDir = Join-Path $env:TEMP "ghost-demo"
New-Item -ItemType Directory -Force $demoDir | Out-Null
Set-Location $demoDir
ghost --demo
```

Linux:

```sh
mkdir -p "$HOME/ghost-demo"
cd "$HOME/ghost-demo"
ghost --demo
```

The demo is offline and uses simulated findings. It may use Ollama on localhost for its report summary if the service is running.

## Build, test, and lint from source

From the repository root:

```sh
cargo fmt --all -- --check
cargo test --locked
cargo clippy --locked --all-targets --all-features -- -D warnings
```

Run the app directly from a checkout with `cargo run -- [OPTIONS]` (for example, `cargo run -- --demo`). Available options include `--report` to generate a report on exit and `--ghost` to enable Ghost Mode.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidance. GHOST is licensed under the [MIT License](LICENSE).
