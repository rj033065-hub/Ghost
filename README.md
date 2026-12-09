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

# GHOST: Autonomous Pentest Orchestrator

**GHOST** is a terminal-based, AI-driven penetration testing tool that automates the offensive security kill chain. Unlike traditional scanners that only report open ports, GHOST **thinks** like a human operator. It runs parallel reconnaissance swarms, pivots through compromised hosts, and uses a local LLM (Ollama) to contextualize findings and suggest the next most impactful actions.

## 🚀 Key Features

*   **Parallel Swarm:** Orchestrates `nmap`, `subfinder`, and `nuclei` concurrently for faster reconnaissance.
*   **Lateral Movement:** Automatically pivots through compromised hosts to discover internal subnets (SMB/NetBIOS pivoting).
*   **Redacted Credential Harvesting:** Extracts variable names from `.env` and `wp-config.php` files without leaking actual secrets in the report.
*   **Self-Healing Strategy:** If a tool fails, GHOST disables it and adjusts its LLM prompt context to avoid suggesting broken tools.
*   **Adaptive Environment Detection:** Automatically switches strategies for Windows (Impacket), Kubernetes (KubeHunter), or Linux targets.
*   **Ghost Mode:** Run unattended in the background with a minimal TUI status bar.
*   **Professional Reporting:** Generates a Markdown report with an LLM-generated executive summary and embedded evidence.

## 📸 Live Demo

*(Place your 30-second TUI GIF here)*

## 🛠️ Prerequisites

GHOST is a Rust application that orchestrates external security tools and a local LLM. You will need:

1.  **Rust Toolchain:** [Rustup](https://rustup.rs/)
2.  **Ollama:** For local LLM inference ([ollama.com](https://ollama.com))
3.  **Security Tools:**
    *   `nmap`
    *   `subfinder`
    *   `nuclei`
4.  **LLM Model:** `llama3` (or `mistral`/`codellama`)

## 💻 Installation

### Windows (PowerShell)

1.  **Install Rust:**
    ```powershell
    irm https://sh.rustup.rs -o rustup-init.exe; .\rustup-init.exe
    ```
2.  **Install Ollama:**
    ```powershell
    irm https://ollama.com/install.ps1 | iex
    ```
3.  **Pull the LLM Model:**
    ```powershell
    ollama pull llama3
    ```
4.  **Install Security Tools (via Chocolatey or Scoop):**
    ```powershell
    choco install nmap
    # Subfinder and Nuclei can be downloaded from their respective GitHub releases
    ```

### Linux (Ubuntu/Debian)

1.  **Install Rust:**
    ```bash
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
    ```
2.  **Install Ollama:**
    ```bash
    curl -fsSL https://ollama.com/install.sh | sh
    ```
3.  **Pull the LLM Model:**
    ```bash
    ollama pull llama3
    ```
4.  **Install Security Tools:**
    ```bash
    sudo apt-get install nmap
    # Subfinder and Nuclei can be downloaded from their respective GitHub releases
    ```

### Building GHOST

Once your prerequisites are installed, build GHOST from source:

```bash
git clone https://github.com/your-username/ghost.git
cd ghost
cargo build --release
