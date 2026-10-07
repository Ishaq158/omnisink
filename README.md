# OmniSink

```
  ██████╗ ███╗   ███╗███╗   ██╗██╗███████╗██╗███╗   ██╗██╗  ██╗
 ██╔═══██╗████╗ ████║████╗  ██║██║██╔════╝██║████╗  ██║██║ ██╔╝
 ██║   ██║██╔████╔██║██╔██╗ ██║██║███████╗██║██╔██╗ ██║█████╔╝
 ██║   ██║██║╚██╔╝██║██║╚██╗██║██║╚════██║██║██║╚██╗██║██╔═██╗
 ╚██████╔╝██║ ╚═╝ ██║██║ ╚████║██║███████║██║██║ ╚████║██║  ██╗
  ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═══╝╚═╝╚══════╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝
```

**Policy-Driven DNS Sinkhole & Multi-Category Network Security Gateway**

> Version 1.0.0 · Zero-Dependency Java 17+ · RFC 1035 Compliant

OmniSink is a self-contained DNS sinkhole server that intercepts DNS queries and enforces configurable, category-based filtering policies — blocking ads, trackers, malware, phishing, adult content, and social media domains — while forwarding legitimate queries to an upstream resolver. A built-in web dashboard provides real-time visibility into traffic and policy decisions.

---

## Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [Project Structure](#project-structure)
- [Quick Start](#quick-start)
  - [Windows](#windows)
  - [Linux / macOS](#linux--macos)
  - [Maven (advanced)](#maven-advanced)
- [Configuration](#configuration)
  - [CLI Flags](#cli-flags)
  - [Domain Lists](#domain-lists)
- [Web Dashboard](#web-dashboard)
- [Testing](#testing)
- [How It Works](#how-it-works)
- [Port 53 Notes](#port-53-notes)
- [License](#license)

---

## Features

- 🛡️ **Multi-category DNS sinkholing** — block ads, trackers, phishing, malware, adult content, and social media
- 🏛️ **Hybrid Two-Tier Threat Defense** — Tier 1 in-memory policy engine + Tier 2 Cloudflare Security (`1.1.1.3`) upstream
- ✅ **Allowlist override** — domains on the allowlist are always resolved, regardless of other rules
- 🔁 **Upstream relay with fallback** — primary resolver (default: `1.1.1.3`) with automatic failover to `1.0.0.3`
- 📊 **Live web dashboard** — real-time query log, verdict breakdown, and traffic statistics (default: `http://localhost:8080`)
- ⚡ **Zero external dependencies** — pure Java 17 standard library; no third-party JARs required
- 📄 **Flexible list format** — plain domain-per-line or hosts-file (`0.0.0.0 domain.com`) format; comments (`#`) supported
- 🌐 **Subdomain inheritance** — blocking `doubleclick.net` automatically blocks `ads.doubleclick.net`
- 🔧 **Fully configurable** — DNS port, web port, and upstream resolver configurable at startup
- 🪟 **Cross-platform** — ships with `run.bat` (Windows) and `run.sh` (Linux/macOS)
- 🔒 **RFC 1035 compliant** — standard UDP DNS wire-format processing

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                    OmniSink                         │
│                                                     │
│  ┌────────────┐   ┌──────────────┐   ┌──────────┐  │
│  │ DnsServer  │──▶│ PolicyEngine │──▶│ Sinkhole │  │
│  │ (UDP :53)  │   │              │   │ 0.0.0.0  │  │
│  └────────────┘   └──────┬───────┘   └──────────┘  │
│         │                │ ALLOWED                  │
│         │         ┌──────▼───────┐                  │
│         │         │UpstreamRelay │                  │
│         │         │1.1.1.1/8.8.8│                  │
│         │         └──────────────┘                  │
│         │                                           │
│  ┌──────▼──────────┐   ┌─────────────────────┐     │
│  │ StatsWebServer  │   │    RuleManager       │     │
│  │  (HTTP :8080)   │   │ ads / phishing /     │     │
│  │  Live Dashboard │   │ adult / social /...  │     │
│  └─────────────────┘   └─────────────────────┘     │
└─────────────────────────────────────────────────────┘
```

| Component | Package | Responsibility |
|---|---|---|
| `Main` | `com.omnisink` | Entry point, argument parsing, component wiring |
| `DnsServer` | `com.omnisink.network` | UDP DNS listener, RFC 1035 packet handling |
| `UpstreamRelay` | `com.omnisink.network` | Forwards allowed queries to upstream resolvers |
| `PolicyEngine` | `com.omnisink.engine` | Evaluates domain against all category rules |
| `RuleManager` | `com.omnisink.engine` | Loads and manages domain blocklists/allowlist |
| `StatsWebServer` | `com.omnisink.web` | HTTP dashboard with live query statistics |

---

## Requirements

| Dependency | Version |
|---|---|
| Java JDK | **17 or later** (full JDK, not just JRE) |
| Maven | 3.8+ *(optional — only needed for `mvn` builds)* |

> **No other dependencies.** All networking, HTTP serving, and DNS parsing use the Java 17 standard library only.

Download JDK 17+: https://adoptium.net

---

## Project Structure

```
OmniSink/
├── lists/                          # Domain policy lists (editable)
│   ├── ads.txt                     # Ads & tracker domains
│   ├── adult.txt                   # Adult content domains
│   ├── allowlist.txt               # Always-allowed domains (overrides all blocks)
│   ├── blacklist.txt               # General blacklist
│   ├── phishing.txt                # Phishing & malware domains
│   └── social.txt                  # Social media domains
│
├── src/
│   └── main/
│       ├── java/com/omnisink/
│       │   ├── Main.java           # Application entry point
│       │   ├── engine/             # PolicyEngine, RuleManager
│       │   ├── model/              # Domain verdict models
│       │   ├── network/            # DnsServer, UpstreamRelay
│       │   ├── parser/             # DNS wire-format parser
│       │   └── web/                # StatsWebServer (HTTP dashboard)
│       └── resources/
│           └── web/                # Dashboard HTML/CSS/JS assets
│
├── pom.xml                         # Maven build descriptor
├── run.bat                         # Windows build & run script
└── run.sh                          # Linux / macOS build & run script
```

---

## Quick Start

### Windows

```bat
:: Compile and run (falls back to port 5353 if 53 is unavailable)
run.bat

:: Custom ports
run.bat --dns-port 5353 --web-port 9090

:: Use a different upstream resolver
run.bat --upstream 9.9.9.9
```

> **Administrator required for port 53.** Right-click `run.bat` → *Run as administrator*, or launch from an elevated terminal.  
> You may also need to stop the Windows DNS Client service first:
> ```bat
> sc stop "Dnscache"
> ```

### Linux / macOS

```bash
# Compile and run (non-root, falls back to port 5353)
./run.sh

# Run on privileged port 53 (requires root)
sudo ./run.sh

# Custom ports and upstream
./run.sh --dns-port 5353 --web-port 9090 --upstream 9.9.9.9
```

### Maven (advanced)

```bash
# Build a self-contained fat JAR
mvn package

# Run the fat JAR
java --add-exports=jdk.httpserver/sun.net.httpserver=ALL-UNNAMED \
     -jar target/OmniSink.jar \
     --dns-port 5353 --web-port 8080

# Run without packaging (development)
mvn exec:java
```

---

## Configuration

### CLI Flags

| Flag | Default | Description |
|---|---|---|
| `--dns-port <port>` | `53` | UDP port to listen for DNS queries |
| `--web-port <port>` | `8080` | TCP port for the web dashboard |
| `--upstream <ip>` | `1.1.1.3` | Primary upstream DNS resolver IP (Cloudflare Security) |

> `1.0.0.3` (Cloudflare Security Secondary) is used as the automatic fallback upstream.

### Domain Lists

Lists live in the `lists/` directory next to the run script (or JAR). Each file maps to a blocking category:

| File | Verdict | Description |
|---|---|---|
| `allowlist.txt` | `ALLOWED` | Always resolved — overrides every block category |
| `ads.txt` | `BLOCKED_AD` | Advertising networks and trackers |
| `phishing.txt` | `BLOCKED_PHISHING` | Phishing and malware domains |
| `adult.txt` | `BLOCKED_ADULT` | Adult content domains |
| `social.txt` | `BLOCKED_SOCIAL` | Social media platforms |
| `blacklist.txt` | `BLOCKED_CUSTOM` | General-purpose custom blacklist |
| *(Upstream)* | `BLOCKED_UPSTREAM` | Cloudflare Security 1.1.1.3 threat / adult block |

**Supported list formats** (both work in the same file):

```
# Comment lines start with #

# Plain domain (one per line)
doubleclick.net
ads.example.com

# Hosts-file format (IP address is ignored)
0.0.0.0 tracker.example.com
127.0.0.1 malware.example.net
```

**Subdomain inheritance:** Blocking `doubleclick.net` also blocks `ads.doubleclick.net`, `static.doubleclick.net`, etc.

Edit any `.txt` file and **restart OmniSink** to apply changes.

---

## Web Dashboard

Open your browser at:

```
http://localhost:8080
```

The dashboard provides:

- **Total queries** processed since startup
- **Verdict breakdown** — Allowed vs. Blocked (by category)
- **Live query log** — recent DNS queries with domain, verdict, and timestamp
- **Per-category traffic statistics**

---

## Testing

With OmniSink running, use `nslookup` to verify behavior:

```bash
# Blocked domains — should return 0.0.0.0
nslookup doubleclick.net 127.0.0.1           # Ads      → BLOCKED_AD
nslookup free-vbucks-login.com 127.0.0.1     # Phishing → BLOCKED_PHISHING

# Allowed domains — should return real IP
nslookup wikipedia.org 127.0.0.1             # Allowlisted → ALLOWED
nslookup github.com 127.0.0.1               # Allowlisted → ALLOWED
```

If using a non-standard port (e.g., `5353`):

```bash
nslookup -port=5353 doubleclick.net 127.0.0.1
```

**Sinkhole response:** Blocked domains receive `0.0.0.0` (IPv4) or `::` (IPv6), effectively killing the connection before it starts.

---

## How It Works

1. **Startup** — All `lists/*.txt` files are loaded into `RuleManager`, building in-memory domain sets per category.
2. **DNS query arrives** — `DnsServer` receives a UDP packet and parses the RFC 1035 wire-format query.
3. **Policy evaluation** — `PolicyEngine` checks the domain in priority order:
   1. **Allowlist** — if matched, forward to upstream immediately.
   2. **Block categories** — if matched in any blocklist, return sinkhole response (`0.0.0.0`).
   3. **Default** — if unmatched, forward to the upstream resolver.
4. **Upstream relay** — Allowed queries go to the primary resolver (`1.1.1.1`), with automatic failover to `8.8.8.8`.
5. **Statistics** — Every query verdict is recorded and surfaced on the web dashboard.
6. **Graceful shutdown** — `Ctrl+C` invokes the JVM shutdown hook, cleanly stopping the DNS and web servers.

---

## Port 53 Notes

Port 53 is a privileged port (< 1024) that requires elevated permissions:

| OS | Requirement |
|---|---|
| **Windows** | Run as Administrator; optionally stop `Dnscache` service (`sc stop "Dnscache"`) |
| **Linux** | Run with `sudo`, or grant `cap_net_bind_service` to the JVM |
| **macOS** | Run with `sudo` |

**Automatic fallback:** If port 53 is unavailable, OmniSink automatically falls back to **port 5353**. The actual bound port is printed in the startup output.

---

## License

This project is provided as-is for educational and personal use.
