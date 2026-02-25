# 🌐 XrayChecker

**Multithreaded V2Ray/Xray Proxy Tester**  
*Fast, Hardcore, Efficient*

v1.0.1

## ⚡ Introduction

**XrayChecker** — a Python-based batch testing tool for V2Ray/Xray proxy availability and latency. This script supports parsing configurations from files or URLs (e.g., GitHub raw links), decoding Base64 (and other formats), generating temporary configuration files, and performing real availability tests via the Xray core.

### 🔥 Core Features
*   **Protocols Supported**: `VMess`, `VLESS`, `Trojan`, `Shadowsocks`, `Hysteria2`.
*   **Smart Parsing**: Extracts proxy information from messy text, Base64 strings, or subscription links.
    - (Simply put, no matter how you write the links, the script can basically recognize them.)
*   **Batch Mode**: 1 Xray core corresponds to 1 batch of proxies, with parallel processing within the batch. Supports up to 1337 concurrent batches.
*   **Operation Modes**: Beautiful interactive menu / Command-line interface (CLI) – two ways.
*   **Auto Sorting**: Automatically sorts available proxies by latency (ping) or speed.
*   **Speed Test**: Optional download speed test feature.
*   **Rich Interface**: Various beautiful loading animations and menu interactions.
*   **Flexible Configuration**: Includes a configuration file with many customizable parameters.
*   **Debug Retention**: When the core crashes, it automatically saves `batch*.json` files and logs to the `./failed_batches` directory, and outputs the reproduction command `xray run -test -c ...`.
*   **Parsing Self-Test**: Quickly test parsing functionality (automatically fixes encoding issues like `&amp;`, `&amp%3B`, `%26amp%3B`, etc.).
*   **SS Security Filter**: Filters Shadowsocks links containing unsupported encryption methods (whitelist only AEAD series) to avoid `Exit: 23` errors.
*   **REALITY Strict Validation**: Verifies `pbk` (base64url format → strictly requires 32 bytes) and normalizes `sid` (shortId hexadecimal format).

---

## ⚠️ Important: Xray Core

The script **must** depend on the `xray`/`xray.exe` core program (or compatible version) to run.
If the core is not installed, please download the corresponding system archive from the `XTLS/Xray-core` release page and extract it into the `./bin` directory.

### 🛠️ Manual Installation
1. Go to the Xray-core releases page:  
   👉 [**https://github.com/XTLS/Xray-core/releases**](https://github.com/XTLS/Xray-core/releases)
2. Download the archive for your system/architecture (e.g., `Xray-windows-64.zip`).
3. After extraction, place `xray.exe` in the same directory as the script or in the `./bin` directory.

> 📂 Recommended directory structure:
> - `v2rayChecker.py`
> - `bin/xray.exe` or `bin/xray`
> - `aggregator.py` (optional, for `--agg` parameter)

---

## 🚀 Installation & Running

### 1. Clone the Repository
```bash
git clone https://github.com/limingda1212/XrayChecker
cd XrayChecker
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```
**Make sure xray is installed**

### 3. Run
**Interactive Menu Mode:**
```bash
python v2rayChecker.py
```

**Command-Line Mode (Examples):**
```bash
# Test proxies from a file
python v2rayChecker.py -f "proxies.txt"

# Test from a subscription link
python v2rayChecker.py -u "https://example.com/sub"

# Specify number of threads and timeout
python v2rayChecker.py -f "list.txt" -T 50 -t 2
```

---

## ⚙️ config.json (Key Configuration Items)

A configuration file is automatically generated on first run (or when new config items are added). Key items:

- `core_path`: Path to the core executable (can be `"xray"` or `bin/xray`).

---

## 🧪 Parsing Self-Test
Test whether the URL parser can correctly handle HTML/URL encoding in parameters (`security/pbk/sid/flow/...` fields).

```bash
python v2rayChecker.py --self-test
```

---

## 🐛 Debug Mode
Special debug mode: tests only 1 proxy per batch with only 1 thread, for quickly locating problematic links/configurations.

```bash
python v2rayChecker.py -f "proxies.txt" --debug
```

---

## 🧯 Xray Crash Debugging (Exit: 23)
If the core fails to start, the script will save relevant files to the `./failed_batches` directory and output the reproduction command `xray run -test -c ...`.

---

## ⚙️ Command-Line Arguments

| Argument | Description                                |
| :--- |:----------------------------------|
| `-m`, `--menu` | Force start interactive menu                         |
| `-f`, `--file` | Proxy file path (.txt format)                   |
| `-u`, `--url` | Subscription link or proxy list URL                     |
| `--agg` | Start built-in proxy aggregator (scraper)                   |
| `--agg-cats` | Aggregator data source categories (e.g., `1 2`)                |
| `--agg-filter` | Aggregator keyword filtering (e.g., `vless reality`)      |
| `-o`, `--output` | Output file for available proxies (default: `sortedProxy.txt`)    |
| `-T`, `--threads` | Maximum number of concurrent core programs (batches)                    |
| `-t`, `--timeout` | Response timeout in seconds (default: 3)                    |
| `-l`, `--lport` | Starting local port for core programs (default: 1080)               |
| `-c`, `--core` | Path to core executable (xray/v2ray)           |
| `-d`, `--domain` | Test domain for connection (default: Google/CF generate_204) |
| `-n`, `--number` | Limit number of proxies to test (test only first N)                |
| `--reuse` | Re-test proxies from the result file (`sortedProxy.txt`)   |
| `-s`, `--shuffle` | Shuffle proxy list before testing                         |
| `--t2exec` | Delay time (seconds) waiting for core to start                     |
| `--t2kill` | Delay time after terminating core process                      |
| `--speed` | Enable download speed test (instead of only latency testing)                 |
| `--sort` | Result sorting method: `ping` (latency) or `speed` (speed)    |
| `--speed-url` | URL for speed test file                          |
| `--self-test` | Run URL parsing self-test                       |
| `--debug` | Debug mode (1 proxy per batch, 1 thread)               |

---

### 📜 License

This project is licensed under the **MIT** License.