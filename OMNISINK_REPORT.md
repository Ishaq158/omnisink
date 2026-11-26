# OmniSink: Comprehensive Technical Architecture & Project Analysis Report

**Document Version:** 1.0.0  
**Target Codebase:** OmniSink v1.0.0  
**Analyzed Environment:** Java 17+ / OpenJDK 21 LTS  
**Generated File:** `OMNISINK_REPORT.md` (Project Root)

---

## 1. Overview

### What is OmniSink?
OmniSink is an open-source, zero-dependency, policy-driven Domain Name System (DNS) sinkhole and multi-category network security gateway written entirely in pure Java (JDK 17+).

### What is its Purpose?
Every time any device on a computer network visits a website or opens an application, it first asks a DNS server to translate a human-readable domain name (like `wikipedia.org` or `doubleclick.net`) into a machine-readable IP address (like `103.102.166.224`).

OmniSink acts as a local DNS interceptor. It sits between client devices (phones, computers, smart TVs) and the broader Internet:
1. When a client requests a **safe domain**, OmniSink forwards the query to a secure upstream resolver (by default, Cloudflare Security `1.1.1.3`) and returns the real IP address.
2. When a client requests a **harmful or unwanted domain** (such as an ad tracker, phishing site, malware payload, adult content site, or social media distraction), OmniSink "sinkholes" the request. Instead of returning the true server IP, it instantly responds with `0.0.0.0` (or `::` for IPv6). Because `0.0.0.0` is a non-routable address, the client's device cannot connect to the blocked server, silently preventing tracking, ad loading, malware infection, or distraction.
3. OmniSink embeds a zero-dependency HTTP server that serves an interactive, real-time web telemetry dashboard accessible in any browser at `http://localhost:8080`.

### Who is it For?
* **Home Network Administrators:** Users wanting network-wide ad blocking and parental controls across all household devices (including Smart TVs, consoles, and mobile phones) without configuring each device individually.
* **Students & Developers:** Individuals seeking a distraction-free "Study Mode" to block social media and gaming sites during work hours.
* **Security Practitioners & Small Businesses:** Organizations requiring a lightweight, easily auditable threat prevention gateway that blocks known malware, phishing domains, and command-and-control servers.
* **Anyone seeking an alternative to Pi-hole or AdGuard Home** that requires **no Docker, no Linux virtual machine, and zero third-party packages or databases**.

---

## 2. Features: Implemented vs. Documented

### What is Actually Implemented in the Code
Every claim below is verified against the source code:

1. **RFC 1035 UDP DNS Server (`DnsServer.java`, `DnsParser.java`, `DnsResponseBuilder.java`):**
   * Listens for standard UDP DNS query packets on port 53 (or automatic fallback ports).
   * Fully decodes question sections, handles QTYPE A (IPv4) and AAAA (IPv6).
   * Generates valid synthetic DNS responses with `0.0.0.0` or `::` and configurable TTL (60 seconds).
   * Implements custom local loopback PTR response (`1.0.0.127.in-addr.arpa` -> `omnisink.local`) for diagnostic tools like `nslookup` (`DnsServer.java#L210`).

2. **Hierarchical Multi-Category Policy Engine (`PolicyEngine.java`):**
   * Supports 7 enumerated verdict decisions: `ALLOWED`, `BLOCKED_AD`, `BLOCKED_PHISHING`, `BLOCKED_ADULT`, `BLOCKED_STUDY`, `BLOCKED_CUSTOM`, and `BLOCKED_UPSTREAM` (`RuleVerdict.java`).
   * Hierarchical domain label traversal for subdomain inheritance (e.g., blocking `doubleclick.net` automatically blocks `ads.doubleclick.net` and `track.sub.doubleclick.net`).
   * Absolute allowlist override: any domain matching `allowlist.txt` is permitted regardless of other block rules.

3. **Hybrid Two-Tier Threat Defense (`UpstreamRelay.java`, `DnsServer.java`):**
   * **Tier 1 (In-Memory Policy Engine):** Local high-speed domain matching against local blocklists.
   * **Tier 2 (Cloudflare Security Upstream):** Queries passing Tier 1 are relayed to `1.1.1.3:53` (Cloudflare's malware & adult filtering DNS).
   * Upstream response inspection (`DnsServer.java#isUpstreamBlocked`): if Cloudflare blocks a domain by returning `0.0.0.0`, `::`, or NXDOMAIN, OmniSink identifies it as `BLOCKED_UPSTREAM` and logs it accordingly.
   * Failover relay: if primary upstream (`1.1.1.3`) times out (2000ms), it automatically falls back to secondary (`1.0.0.3`). If both fail, it returns RFC 1035 `SERVFAIL` (RCODE 2).

4. **Multi-Port Fallback Cascading (`DnsServer.java#bindSocket`):**
   * If UDP port 53 cannot be bound (e.g., non-root user or Windows DNS Client `Dnscache` collision), OmniSink does not crash. It automatically attempts port `5353`, then `15353`, `15354`, and `15355`.

5. **Rule File Ingestion (`RuleManager.java`):**
   * Ingests plain domain lists, `/etc/hosts` formats (`0.0.0.0 domain.com` or `127.0.0.1 domain.com`), strips comments (`#`, `!`, `//`), inline comments, ports, and leading wildcard prefixes (`*.`).

6. **Embedded Telemetry Dashboard & REST API (`StatsWebServer.java`, `index.html`):**
   * Built on JDK's built-in `com.sun.net.httpserver.HttpServer`.
   * Serves single-page responsive dashboard from classpath or filesystem.
   * Serves `/api/stats` returning metrics, categories, policies, and the latest 50 audited transactions.
   * Serves `/api/toggle` to flip policy features dynamically at runtime.
   * Serves `/api/custom-rule` to add domains to the blacklist or allowlist at runtime.

---

### Discrepancies: Code vs. README.md

| Feature / Detail | What `README.md` Claims | What the Actual Code Implements | File & Class Reference |
|---|---|---|---|
| **Upstream DNS Resolver IPs** | Lines 70 & 240 claim upstream is `1.1.1.1/8.8.8.8` (Standard Cloudflare / Google DNS). | Primary is hardcoded to `1.1.1.3` (Cloudflare Security) and secondary is `1.0.0.3`. | `UpstreamRelay.java#L26-L28`, `Main.java#L48` |
| **Study Mode Time Window** | Line 43 & Section 10 describe Study Mode as operating within a schedule (e.g., 6:00 PM – 9:00 PM). | The time check is **never evaluated**. `PolicyEngine.evaluate()` only checks `if (studyMode.get())`. When toggled ON, it blocks social media 24/7. | `PolicyEngine.java#L122-L126` |
| **Persistence of API Rules** | README implies full management through the web dashboard. | Custom rules added via `/api/custom-rule` and toggles flipped via `/api/toggle` are **stored only in memory**. They are NOT written to `lists/blacklist.txt` and are **lost on server restart**. | `PolicyEngine.java#L135-L162`, `StatsWebServer.java#L338-L347` |
| **Upstream Block Detection Accuracy** | README states upstream blocks detect Cloudflare threat sinkholing. | `DnsServer.isUpstreamBlocked()` treats **ANY** `NXDOMAIN` (RCODE 3) as `BLOCKED_UPSTREAM`. A typo for a non-existent domain is falsely reported as an upstream threat block. | `DnsServer.java#L295-L297` |
| **Syntax Error in List File** | `adult.txt` is listed as clean blocklist. | Line 38 of `adult.txt` contains `reality kings com` (space separated instead of dot separated). This line loads as an invalid domain string that can never match a DNS query. | `lists/adult.txt#L38` |

---

## 3. Tech Stack

* **Programming Language:** Java 17+ (tested and compatible with Java 17 LTS through Java 21 LTS).
* **Build System:** 
  * Apache Maven (optional, configured via `pom.xml`).
  * Direct JDK scripts: `run.bat` (Windows Batch) and `run.sh` (POSIX Bash) invoke `javac` directly without requiring Maven.
* **External Runtime Dependencies:** **NONE (0 Dependencies).**
* **JDK Standard Library Modules Utilized:**
  * `java.net`: `DatagramSocket`, `DatagramPacket`, `InetAddress`, `InetSocketAddress`, `SocketAddress`, `SocketTimeoutException`, `URI`, `URLDecoder`
  * `jdk.httpserver`: `com.sun.net.httpserver.HttpServer`, `HttpExchange`
  * `java.util.concurrent`: `ConcurrentHashMap`, `ArrayDeque`, `Executors`, `ExecutorService`, `ReentrantLock`
  * `java.util.concurrent.atomic`: `AtomicBoolean`, `AtomicInteger`, `AtomicLong`
  * `java.util.logging`: `Logger`, `Level`, `ConsoleHandler`, `SimpleFormatter`
  * `java.io`: `ByteArrayOutputStream`, `BufferedReader`, `FileReader`, `InputStream`, `OutputStream`, `File`
  * `java.time`: `Instant`, `ZoneId`, `DateTimeFormatter`
  * `java.nio.charset`: `StandardCharsets`
* **Frontend Web Stack:**
  * Vanilla HTML5, CSS3, and ES6+ JavaScript.
  * Zero CDN dependencies, zero external web fonts, zero NPM modules. Fully air-gapped and self-contained.

---

## 4. Project Structure

```
OmniSink/
├── .gitignore                               # Specifies intentionally untracked files for Git
├── pom.xml                                  # Maven project configuration and packaging descriptor
├── README.md                                # High-level project overview and quick-start guide
├── run.bat                                  # Windows build, resource-copy, and execution batch script
├── run.sh                                   # Linux/macOS build, resource-copy, and execution shell script
│
├── lists/                                   # Domain rule files loaded into memory at startup
│   ├── ads.txt                              # Known advertising, telemetry, and tracking domains
│   ├── adult.txt                            # Adult content and mature website domains
│   ├── allowlist.txt                        # Permitted domains that bypass all blocking rules
│   ├── blacklist.txt                        # User-defined custom blocked domains
│   ├── phishing.txt                         # Known malware, phishing, and scam domain signatures
│   └── social.txt                           # Social media, gaming, and distraction domains (Study Mode)
│
├── src/
│   └── main/
│       ├── java/com/omnisink/
│       │   ├── Main.java                    # Application entry point, argument parsing, component wiring
│       │   │
│       │   ├── engine/
│       │   │   ├── PolicyEngine.java        # Core policy evaluator, toggle manager, subdomain matcher
│       │   │   └── RuleManager.java         # Disk reader and parser for all files in the lists/ folder
│       │   │
│       │   ├── model/
│       │   │   ├── DnsQuery.java            # Immutable value object representing a decoded DNS query
│       │   │   ├── QueryRecord.java         # Audit telemetry model stored in the in-memory ring buffer
│       │   │   └── RuleVerdict.java         # Enum of policy decisions, labels, and UI accent colors
│       │   │
│       │   ├── network/
│       │   │   ├── DnsResponseBuilder.java  # RFC 1035 binary response encoder (0.0.0.0, ::, PTR, SERVFAIL)
│       │   │   ├── DnsServer.java           # Multi-threaded UDP socket server and request dispatcher
│       │   │   └── UpstreamRelay.java       # UDP DNS forwarder to Cloudflare with failover support
│       │   │
│       │   ├── parser/
│       │   │   └── DnsParser.java           # RFC 1035 binary wire-format parser for raw UDP datagrams
│       │   │
│       │   └── web/
│       │       ├── SimpleJson.java          # Minimal hand-rolled JSON serializer for Java objects
│       │       └── StatsWebServer.java      # Embedded JDK HTTP server, REST API, and telemetry recorder
│       │
│       └── resources/
│           └── web/
│               ├── index.html               # Single-page frontend dashboard with CSS and JavaScript
│               └── logo.png                 # OmniSink brand logo served to the browser
│
└── target/classes/                          # Compiled bytecode and copied web assets
```

---

## 5. Architecture

### Component Relationship Diagram

```mermaid
flowchart TD
    Client["Client Device (PC / Phone / Browser)"]
    
    subgraph OmniSink ["OmniSink Gateway Application"]
        DnsServ["DnsServer (UDP Port 53 / 5353)<br/>Worker Thread Pool (20 threads)"]
        Parser["DnsParser<br/>(RFC 1035 Wire Format)"]
        Engine["PolicyEngine<br/>(ConcurrentHashMap Sets)"]
        Rules["RuleManager<br/>(Reads ./lists/*.txt)"]
        RespBuilder["DnsResponseBuilder<br/>(Synthesizes 0.0.0.0 / ::)"]
        Relay["UpstreamRelay<br/>(Ephemeral UDP Sockets)"]
        Stats["StatsWebServer<br/>(Embedded HTTP :8080)<br/>Atomic Counters & Ring Buffer"]
    end
    
    UpstreamPrimary["Primary Upstream<br/>Cloudflare Security 1.1.1.3:53"]
    UpstreamSecondary["Secondary Upstream<br/>Cloudflare Fallback 1.0.0.3:53"]
    Browser["Admin Web Browser<br/>http://localhost:8080"]

    %% Flow
    Client -->|"1. UDP DNS Query"| DnsServ
    DnsServ -->|"2. Raw Payload"| Parser
    Parser -->|"3. DnsQuery Object"| DnsServ
    Rules -.->|"Startup Load"| Engine
    DnsServ -->|"4. evaluate(domain)"| Engine

    %% Decision branch
    Engine -->|"Verdict: BLOCKED_*"| RespBuilder
    RespBuilder -->|"5a. Synthetic 0.0.0.0 Datagram"| DnsServ
    
    Engine -->|"Verdict: ALLOWED"| Relay
    Relay -->|"5b. Forward Query"| UpstreamPrimary
    UpstreamPrimary -.->|"Timeout (2s)"| UpstreamSecondary
    UpstreamPrimary -->|"Upstream Response"| Relay
    UpstreamSecondary -->|"Upstream Response"| Relay
    Relay -->|"Upstream Response Bytes"| DnsServ

    %% Upstream inspection & stats
    DnsServ -->|"6. Inspect for Cloudflare Block"| DnsServ
    DnsServ -->|"7. recordQuery(telemetry)"| Stats
    DnsServ -->|"8. Send UDP Response"| Client

    %% Web UI
    Browser -->|"GET /api/stats (every 1.2s)"| Stats
    Browser -->|"POST /api/toggle & /api/custom-rule"| Stats
    Stats -->|"Mutate State"| Engine
```

### Component Responsibility Matrix

| Class Name | Package | Primary Responsibility |
|---|---|---|
| `Main` | `com.omnisink` | Orchestrates bootstrapping, parses CLI flags, wires components, registers shutdown hook. |
| `DnsServer` | `com.omnisink.network` | Manages UDP listening socket, binds ports with fallback, dispatches packets to worker pool. |
| `DnsParser` | `com.omnisink.parser` | Stateless RFC 1035 binary wire-format parser that extracts query details into `DnsQuery`. |
| `PolicyEngine` | `com.omnisink.engine` | Thread-safe decision engine evaluating domain names against prioritized category sets. |
| `RuleManager` | `com.omnisink.engine` | Parses raw disk text files from `lists/` into normalized, lowercase domain sets. |
| `UpstreamRelay` | `com.omnisink.network` | Transparent UDP DNS client that forwards allowed queries to upstream resolvers. |
| `DnsResponseBuilder`| `com.omnisink.network` | Encodes RFC 1035 binary responses: sinkhole answers (`0.0.0.0`), local PTR, and SERVFAIL. |
| `StatsWebServer` | `com.omnisink.web` | Serves dashboard UI and JSON API; records telemetry into an audited 50-item ring buffer. |
| `SimpleJson` | `com.omnisink.web` | Lightweight, zero-dependency serialization helper that formats Java maps/primitives to JSON. |

---

## 6. Startup Flow

When you execute `run.bat`, `run.sh`, or `java -cp target/classes com.omnisink.Main`, the application follows a strict 12-step sequence defined in `Main.java#main`:

1. **Configure JUL Logging (`Main.java#L59`):**  
   Initializes `java.util.logging`. Sets format to concise single-line output (`%4$-7s [%2$s] %5$s%6$s%n`) and restricts standard console handler level to `WARNING` to keep stdout clean.
2. **Display ANSI ASCII Art Banner (`Main.java#L62`):**  
   Prints the multi-colored ASCII banner, version string (`v1.0.0`), and RFC 1035 compliance notice.
3. **Parse Command-Line Arguments (`Main.java#L65`):**  
   Scans `args[]` for `--dns-port <int>`, `--web-port <int>`, and `--upstream <ip>`. If non-numeric values are passed, prints a warning and uses defaults (`53`, `8080`, `1.1.1.3`).
4. **Validate Lists Directory (`Main.java#L68`):**  
   Checks if the directory `./lists` exists. If missing, logs a warning and creates it with `mkdirs()`.
5. **Load Domain Rule Lists (`Main.java#L80`):**  
   Instantiates `RuleManager(listsDir)` and invokes `ruleManager.loadAll()`. Reads `allowlist.txt`, `blacklist.txt`, `ads.txt`, `phishing.txt`, `adult.txt`, and `social.txt`.
6. **Initialize PolicyEngine (`Main.java#L85`):**  
   Instantiates `PolicyEngine()` and calls `policyEngine.loadFromRuleManager(ruleManager)`. All parsed domain sets are copied into in-memory `ConcurrentHashMap` key sets.
7. **Start HTTP Dashboard Server (`Main.java#L90`):**  
   Constructs `StatsWebServer(webPort, policyEngine)` and binds to TCP port `webPort` (default 8080). Registers HTTP routes (`/`, `/api/stats`, `/api/toggle`, `/api/custom-rule`, `/logo.png`) and starts the server.
8. **Initialize UpstreamRelay (`Main.java#L97`):**  
   Instantiates `UpstreamRelay(primaryUpstream, "1.0.0.3")`.
9. **Bind & Start DnsServer (`Main.java#L102`):**  
   Calls `new DnsServer(dnsPort, policyEngine, upstreamRelay, statsServer)`.  
   * **Port Fallback Sequence (`DnsServer.java#L393-L428`):** Attempts to bind UDP socket to port `53`. If a `SocketException` occurs (due to missing root/admin privileges or Windows `Dnscache`), it catches the exception and cascades through fallback ports: `5353`, `15353`, `15354`, and `15355`.
   * Calls `dnsServer.start()`, creating a 20-thread daemon executor pool and launching the background UDP receive loop thread `omnisink-dns-listener`.
10. **Register JVM Teardown Hook (`Main.java#L106`):**  
    Installs a `Runtime.getRuntime().addShutdownHook()` thread named `omnisink-shutdown-hook`. When `SIGINT` (Ctrl+C) or `SIGTERM` is received, it cleanly stops `DnsServer` and `StatsWebServer`.
11. **Print Operational Summary (`Main.java#L114`):**  
    Prints the bound DNS UDP port, active web dashboard URL, and example copy-paste `nslookup` commands for testing.
12. **Main Thread Park (`Main.java#L120`):**  
    Executes `Thread.currentThread().join()`, preventing the main thread from terminating while daemon threads process network traffic.

---

## 7. DNS Query Lifecycle

Every DNS request processed by OmniSink moves through an 8-stage pipeline:

```
[Client] ──1. UDP Packet──▶ [DnsServer.receiveLoop]
                                    │ 2. Dispatch
                                    ▼
                          [ThreadPool Worker]
                                    │ 3. Parse
                                    ▼
                          [DnsParser.parse] ──▶ Malformed? ──▶ Drop Packet
                                    │ Valid
                                    ▼
                          [PolicyEngine.evaluate]
                             /             \
                   BLOCKED  /               \  ALLOWED
                           ▼                 ▼
          [DnsResponseBuilder]       [UpstreamRelay.forward]
          (Build 0.0.0.0 / ::)       (Send to 1.1.1.3:53)
                           \                 /
                            ▼               ▼
                       [DnsServer.sendResponse]
                                    │
                                    ▼
                       [StatsWebServer.recordQuery]
                                    │
                                    ▼
                       [Client receives Response]
```

### Detailed Lifecycle Steps

1. **Packet Arrival (`DnsServer.java#L146`):**  
   The client sends a UDP datagram to OmniSink's UDP port. `socket.receive(inPacket)` in `receiveLoop()` captures the packet into a 512-byte buffer.
2. **Immediate Worker Dispatch (`DnsServer.java#L162`):**  
   The receive loop clones the valid byte payload, extracts the client's `SocketAddress`, and passes it to the `threadPool` (20 worker threads). The receive loop is immediately ready for the next query.
3. **Wire-Format Parsing (`DnsParser.java#L39`):**  
   * Validates minimum header size (12 bytes).
   * Reads 16-bit Transaction ID (bytes 0-1) and Flags (bytes 2-3).
   * Verifies `QDCOUNT >= 1` (bytes 4-5).
   * Decodes QNAME: Iterates through length-prefixed labels starting at byte offset 12. If a compression pointer (`0xC0`) is found in a query, it is rejected as malformed.
   * Extracts QTYPE (e.g., `1` for A, `28` for AAAA) and QCLASS (`1` for IN).
   * Copies the raw question slice to mirror it verbatim in the response.
4. **Local Loopback Check (`DnsServer.java#L210`):**  
   If the domain is `1.0.0.127.in-addr.arpa` and QTYPE is `12` (PTR), OmniSink synthesizes a PTR answer pointing to `omnisink.local` so utilities like Windows `nslookup` can identify the server name.
5. **Policy Decision (`PolicyEngine.java#L91`):**  
   The normalized lowercase domain is evaluated against the 7-tier policy chain.
6. **Response Generation:**
   * **If Blocked (`DnsResponseBuilder.java#L89`):**  
     Synthesizes a response matching the client's Transaction ID. Sets flags `0x8180` (Standard Response, Recursion Available, No Error). Copies question section. Appends an Answer Resource Record with TTL=60s:
     * For Type A: RDLENGTH=4, RDATA=`0.0.0.0`.
     * For Type AAAA: RDLENGTH=16, RDATA=`::` (16 zero bytes).
     * For other types (MX, TXT, etc.): ANCOUNT=0 (NODATA response).
   * **If Allowed (`UpstreamRelay.java#L69`):**  
     The raw query packet is forwarded to Cloudflare Security `1.1.1.3:53` via an ephemeral socket. If primary times out in 2000ms, it retries with `1.0.0.3`. If both fail, `DnsResponseBuilder.buildServfailResponse()` returns SERVFAIL (RCODE 2).
7. **Upstream Response Inspection (`DnsServer.java#L247`):**  
   If forwarded to upstream, `isUpstreamBlocked()` inspects Cloudflare's reply. If Cloudflare answered `0.0.0.0`, `::`, or NXDOMAIN, OmniSink updates the verdict to `BLOCKED_UPSTREAM`.
8. **Client Transmission & Telemetry Recording (`DnsServer.java#L244`, `L268`):**  
   The response datagram is transmitted to the client's IP and port via `socket.send()`. Processing time (`latencyMs`) is computed, and `statsServer.recordQuery()` updates atomic counters and appends the transaction to the dashboard ring buffer.

---

## 8. Policy Engine

### Evaluation Priority Order
The policy evaluation logic is defined in `PolicyEngine.java#evaluate` and executes in this strict sequential order:

```
Step 1: Is domain empty or null?
        └── YES ──▶ ALLOWED
Step 2: Does domain match 'allowlist'?
        └── YES ──▶ ALLOWED (Absolute Precedence)
Step 3: Does domain match 'customBlacklist'?
        └── YES ──▶ BLOCKED_CUSTOM
Step 4: Is 'blockPhishing' ON and domain matches 'phishingList'?
        └── YES ──▶ BLOCKED_PHISHING
Step 5: Is 'blockAds' ON and domain matches 'adsList'?
        └── YES ──▶ BLOCKED_AD
Step 6: Is 'blockAdult' ON and domain matches 'adultList'?
        └── YES ──▶ BLOCKED_ADULT
Step 7: Is 'studyMode' ON and domain matches 'socialList'?
        └── YES ──▶ BLOCKED_STUDY
Step 8: Default fallback:
        └── ALLOWED (Forward to Upstream)
```

### Subdomain Inheritance Algorithm
Subdomain inheritance is implemented in `PolicyEngine.java#matches(Set<String> set, String domain)`.

Instead of slow regular expressions, it uses high-speed string slicing:
1. **Exact match check:** `set.contains(domain)`. If `doubleclick.net` is in the set, the query `doubleclick.net` immediately matches in $O(1)$ time.
2. **Label stripping loop:** If not matched, it locates the first dot (`.`) using `domain.indexOf('.')`. It strips the leftmost label:
   * Query: `video.ads.doubleclick.net`
   * Iteration 1: `ads.doubleclick.net` -> checked against set.
   * Iteration 2: `doubleclick.net` -> match found! Returns `true`.
3. If it reaches the top-level domain (`net`) with no match, it terminates and returns `false`.

### Data Structures & Concurrency
* **Domain Sets:** Built with `ConcurrentHashMap.newKeySet()` (`PolicyEngine.java#L36-L41`). Provides lock-free, concurrent reads during high-throughput DNS querying, and safe concurrent insertions/deletions when modified via the web API.
* **Feature Toggles:** Managed using `AtomicBoolean` (`blockAds`, `blockPhishing`, `blockAdult`, `studyMode`). Allows immediate atomic state changes across all worker threads without blocking.

---

## 9. Upstream Relay

### Resolver Configuration
Defined in `UpstreamRelay.java`:
* **Primary Resolver:** `1.1.1.3:53` (Cloudflare DNS for Families - Malware and Adult content blocking).
* **Secondary Resolver:** `1.0.0.3:53` (Secondary Cloudflare Security resolver).
* **Socket Read Timeout:** `2,000` milliseconds (`UpstreamRelay.java#L31`).
* **Buffer Size:** `1024` bytes.

### Ephemeral Socket Architecture
Rather than sharing a single socket across worker threads (which would require locking and cause packet demultiplexing bottlenecks), `UpstreamRelay.java#tryRelay` allocates a new `new DatagramSocket()` inside a Java `try-with-resources` block for each upstream request.
* **Benefit:** Sockets are completely thread-isolated; no locking or synchronization is needed.
* **Trade-off:** Small operating system socket descriptor allocation overhead per relayed query.

### Upstream Block Detection (`DnsServer.java#isUpstreamBlocked`)
When Cloudflare Security blocks a domain, it answers the DNS query. OmniSink parses this upstream response to detect blocks:
1. **Header Inspection:** Reads flags (bytes 2-3).
2. **NXDOMAIN Check:** Checks `rcode == 3`. (Note: this treats normal non-existent domains as upstream blocks).
3. **Payload Inspection:** Skips the 12-byte header and traverses the Question section.
4. **Answer Section Scan:** Traverses each Answer record:
   * If Type is `1` (A) and RDATA equals `0.0.0.0`, it returns `true`.
   * If Type is `28` (AAAA) and all 16 RDATA bytes are `0x00` (`::`), it returns `true`.

---

## 10. Rule Management

### Loading and Parsing (`RuleManager.java`)
Rule files are read from the `lists/` directory at startup:
* `allowlist.txt` -> Populates `allowlist`
* `blacklist.txt` -> Populates `customBlacklist`
* `ads.txt` -> Populates `adsList`
* `phishing.txt` -> Populates `phishingList`
* `adult.txt` -> Populates `adultList`
* `social.txt` -> Populates `socialList`

### Supported File Formats (`RuleManager.java#parseLine`)
`RuleManager` automatically handles diverse list syntaxes:
1. **Plain Domain Format:**  
   `doubleclick.net`
2. **Hosts File Format:**  
   `0.0.0.0 doubleclick.net` or `127.0.0.1 doubleclick.net` (splits by whitespace and takes domain).
3. **Comments:**  
   Ignores full-line comments starting with `#`, `!`, or `//`. Strips inline comments (`domain.com # tracker`).
4. **Ports and Wildcards:**  
   Strips ports (`domain.com:80` -> `domain.com`) and wildcard prefixes (`*.domain.com` -> `domain.com`).
5. **Localhost Filtering:**  
   Ignores `localhost` and `local`.

### Runtime Modification vs. Persistence
* Users can add domains to the blacklist or allowlist via the dashboard or `POST /api/custom-rule`.
* **CRITICAL FINDING:** `PolicyEngine.addToBlacklist()` and `addToAllowlist()` only insert the domain into the in-memory `ConcurrentHashMap`. They **never write back to the disk files** in `lists/`.  
* **Outcome:** Any rules added through the web UI are **lost when the server is restarted**.

---

## 11. Web Dashboard & REST API

The dashboard is powered by `StatsWebServer.java` using `com.sun.net.httpserver.HttpServer`.

### Complete API Specification

#### 1. `GET /`
* **Purpose:** Serves the single-page HTML/CSS/JS dashboard.
* **Response:** `200 OK`, `Content-Type: text/html; charset=UTF-8`.
* **Resolution Order:** Checks classpath resource `web/index.html` (for JAR execution), falls back to filesystem paths (`src/main/resources/web/index.html`, `web/index.html`, `index.html`).

#### 2. `GET /logo.png` & `GET /web/logo.png`
* **Purpose:** Serves the brand logo image.
* **Response:** `200 OK`, `Content-Type: image/png`, `Cache-Control: public, max-age=86400`.

#### 3. `GET /api/stats`
* **Purpose:** Provides a complete telemetry snapshot.
* **Response:** `200 OK`, `Content-Type: application/json`.
* **Example Payload:**
```json
{
  "totalQueries": 142,
  "allowedQueries": 110,
  "blockedQueries": 32,
  "blockRatio": 22.5,
  "uptimeSeconds": 1840,
  "categories": {
    "ads": 18,
    "phishing": 4,
    "adult": 2,
    "study": 0,
    "custom": 5,
    "upstream": 3
  },
  "policies": {
    "blockAds": true,
    "blockPhishing": true,
    "blockAdult": true,
    "studyMode": false
  },
  "recentQueries": [
    {
      "id": 142,
      "time": "12:08:26",
      "clientIp": "127.0.0.1",
      "domain": "doubleclick.net",
      "verdict": "Ad / Tracker",
      "color": "#F59E0B",
      "blocked": true,
      "latencyMs": 3
    }
  ]
}
```

#### 4. `POST /api/toggle`
* **Purpose:** Toggles policy filters on or off.
* **Parameters:** URL query-string or JSON body:
  * `feature`: `blockAds` | `blockPhishing` | `blockAdult` | `studyMode`
  * `enabled`: `true` | `false`
* **Example:** `POST /api/toggle?feature=studyMode&enabled=true`
* **Response:**
  * Success: `200 OK` -> `{"status":"ok","feature":"studyMode","enabled":true}`
  * Failure: `400 Bad Request` -> `{"status":"error","message":"Unknown feature: xyz"}`

#### 5. `POST /api/custom-rule`
* **Purpose:** Dynamically adds a domain to the blacklist or allowlist.
* **Parameters:** URL query-string or JSON body:
  * `domain`: e.g. `example.com`
  * `type`: `blacklist` | `allowlist`
* **Example:** `POST /api/custom-rule?domain=distraction.com&type=blacklist`
* **Response:**
  * Success: `200 OK` -> `{"status":"added","domain":"distraction.com","list":"blacklist"}`
  * Failure: `400 Bad Request` -> `{"status":"error","message":"Missing domain parameter"}`

### Frontend Polling Mechanism (`index.html`)
* Upon document load (`DOMContentLoaded`), `index.html` initiates an immediate call to `fetchStats()`.
* It registers a recurring polling interval:  
  `pollTimer = setInterval(fetchStats, 1200);` (executes every 1.2 seconds).
* Does not require WebSockets. If the server drops offline, the status badge changes from green `GATEWAY ACTIVE` to red `OFFLINE`.

---

## 12. Statistics and Logging

### What is Recorded?
* **Global Metrics (`AtomicLong`):** Total queries, total allowed, total blocked, and block ratio percentage.
* **Category Counters (`AtomicLong`):** Per-category block counters for ads, phishing, adult, study, custom, and upstream.
* **Uptime Tracker:** Calculated using `System.currentTimeMillis() - startTimeMs`.
* **Recent Transaction Ring Buffer (`ArrayDeque<QueryRecord>`):**
  * Fixed maximum capacity of 50 records (`RING_BUFFER_SIZE = 50`).
  * When record 51 arrives, the oldest entry (`removeFirst()`) is dropped.
  * Fields recorded per transaction: `id`, `timestamp`, `formattedTime` (`HH:mm:ss`), `clientIp`, `domain`, `verdict`, and `latencyMs`.

### Memory Bounds
Because the recent queries buffer is capped at exactly 50 entries, OmniSink's telemetry memory footprint is **strictly bounded**. It cannot leak memory or experience out-of-memory errors regardless of how many millions of queries it processes over time.

### Console Logging
* Logging is handled via `java.util.logging.Logger`.
* Formatted in ANSI color on standard stdout:
  * Blocked queries are printed in red: `[BLOCKED - Ad / Tracker] doubleclick.net from 127.0.0.1 (3ms)`
  * Allowed queries are printed in green: `[ALLOWED] wikipedia.org from 127.0.0.1 (47ms)`

---

## 13. Concurrency Model

```
                    ┌───────────────────────────────┐
                    │  omnisink-dns-listener (1)    │
                    │  (Blocking UDP receiveLoop)   │
                    └───────────────┬───────────────┘
                                    │ DatagramPacket
                                    ▼
       ┌─────────────────────────────────────────────────────────┐
       │      omnisink-dns-worker Thread Pool (Fixed: 20)        │
       │   [Worker 1]  [Worker 2]  [Worker 3] ... [Worker 20]    │
       └────────────────────────────┬────────────────────────────┘
                                    │
           ┌────────────────────────┼────────────────────────┐
           ▼                        ▼                        ▼
  PolicyEngine (Atomic)   StatsWebServer (Lock)    UpstreamRelay (Isolated)
  ConcurrentHashMap sets  ReentrantLock on Deque   new DatagramSocket()
```

1. **DNS Ingestion:** Single dedicated daemon listener thread (`omnisink-dns-listener`) runs `socket.receive()`. It never performs parsing, engine lookups, or upstream network operations.
2. **DNS Worker Pool:** Fixed thread pool (`omnisink-dns-worker`) of 20 daemon threads (`DnsServer.java#L93`). Each thread independently parses the packet, consults the policy engine, communicates upstream, builds the response, and records stats.
3. **HTTP Server Pool:** Cached thread pool (`omnisink-http-worker`) created via `Executors.newCachedThreadPool()` handles concurrent HTTP dashboard requests.
4. **Thread Safety Guarantees:**
   * `PolicyEngine`: Backed by `ConcurrentHashMap.newKeySet()` and `AtomicBoolean`. Non-blocking reads; thread-safe mutations.
   * `StatsWebServer`: Counters use `AtomicLong`. The 50-item `ArrayDeque` ring buffer is synchronized using an explicit `java.util.concurrent.locks.ReentrantLock` (`ringLock`).
   * `UpstreamRelay`: Thread-isolated ephemeral UDP sockets. No shared socket state across worker threads.

---

## 14. Configuration & Environment

### CLI Flags & Arguments (`Main.java#parseArgs`)

| CLI Flag | Accepted Value | Default | Description |
|---|---|---|---|
| `--dns-port` | Integer (`1` – `65535`) | `53` | UDP port on which OmniSink listens for DNS queries. |
| `--web-port` | Integer (`1` – `65535`) | `8080` | TCP port on which the HTTP dashboard and REST API run. |
| `--upstream` | IPv4 Address String | `1.1.1.3` | IP address of the primary upstream DNS resolver. |

### Environment Assumptions & Privileges
* **Port 53 Binding:** On both Windows and Unix systems, port 53 is a privileged/system port:
  * **Windows:** Binding to port 53 requires running as Administrator. In addition, the native Windows DNS Client service (`Dnscache`) often occupies port 53. OmniSink automatically detects bind failures and falls back to port `5353`.
  * **Linux / macOS:** Binding to port 53 requires `root` privileges (`sudo`). When run without `sudo`, OmniSink falls back to port `5353`.
* **Working Directory:** OmniSink expects to be executed with the project root as the current working directory so that the `./lists/` directory is discoverable.

---

## 15. How to Build and Run

### Windows

#### Option 1: Automated Script (Recommended)
Open Command Prompt or PowerShell **as Administrator** (for port 53 access):
```cmd
cd OmniSink
.\run.bat
```
With custom parameters:
```cmd
.\run.bat --dns-port 5353 --web-port 8080 --upstream 1.1.1.3
```

#### Option 2: Direct Java Terminal Commands
```powershell
# 1. Create output directory
mkdir -Force target\classes

# 2. Compile Java source files
javac --release 17 -d target\classes (Get-ChildItem -Path src\main\java -Recurse -Filter *.java | ForEach-Object { $_.FullName })

# 3. Copy web assets to classpath
Copy-Item -Path src\main\resources\* -Destination target\classes -Recurse -Force

# 4. Run OmniSink
java -cp target\classes com.omnisink.Main --upstream 1.1.1.3
```

---

### Linux & macOS

#### Option 1: Automated Shell Script
```bash
cd OmniSink
chmod +x run.sh

# Run with sudo for port 53:
sudo ./run.sh

# Or run non-root (falls back to port 5353):
./run.sh
```

#### Option 2: Direct Terminal Commands
```bash
# 1. Create output directory
mkdir -p target/classes

# 2. Compile Java sources
javac --release 17 -d target/classes $(find src/main/java -name "*.java")

# 3. Copy web resources
cp -r src/main/resources/* target/classes/

# 4. Run OmniSink
java -cp target/classes com.omnisink.Main --upstream 1.1.1.3
```

---

### Maven Build (Cross-Platform)

```bash
# Compile and package executable JAR
mvn clean package

# Run the packaged JAR
java -jar target/OmniSink.jar
```

---

## 16. How to Test: Manual Commands & Expected Results

Run these commands in a separate terminal while OmniSink is running.

### Test 1: Ad Domain (Verdict: `BLOCKED_AD`)
* **Command:**
  ```powershell
  Resolve-DnsName -Name doubleclick.net -Server 127.0.0.1 -DnsOnly
  ```
  *(Or on Linux/macOS):*
  ```bash
  dig @127.0.0.1 -p 53 doubleclick.net A
  ```
* **Expected Result:** Resolves immediately to `0.0.0.0` (IPv4) or `::` (IPv6). Console outputs `[BLOCKED - Ad / Tracker]`.

### Test 2: Phishing Domain (Verdict: `BLOCKED_PHISHING`)
* **Command:**
  ```powershell
  Resolve-DnsName -Name free-vbucks-login.com -Server 127.0.0.1 -DnsOnly
  ```
* **Expected Result:** Resolves to `0.0.0.0`. Console outputs `[BLOCKED - Phishing / Threat]`.

### Test 3: Allowed Domain (Verdict: `ALLOWED`)
* **Command:**
  ```powershell
  Resolve-DnsName -Name wikipedia.org -Server 127.0.0.1 -DnsOnly
  ```
* **Expected Result:** Resolves to Wikipedia's legitimate public IP (e.g. `103.102.166.224`). Console outputs `[ALLOWED]`.

### Test 4: Allowlist Precedence Override
`google.com` is in `allowlist.txt`. Even though subdomains like `ads.google.com` match advertising patterns:
* **Command:**
  ```powershell
  Resolve-DnsName -Name google.com -Server 127.0.0.1 -DnsOnly
  ```
* **Expected Result:** Resolves to Google's real IP address because allowlist has absolute precedence.

### Test 5: Verify Telemetry API
* **Command:**
  ```powershell
  curl.exe -s http://localhost:8080/api/stats
  ```
* **Expected Result:** JSON payload showing updated query count, blocked count, and latest transactions.

---

## 17. Limitations, Security Concerns, and Bugs

### 1. Unsupported Protocols
* **No TCP DNS Support (RFC 7766):** OmniSink only listens on UDP. If a DNS query or response exceeds 512 bytes and requires TCP fallback, the query will fail.
* **No Encrypted DNS (DoH / DoT):** Does not support DNS-over-HTTPS (DoH) or DNS-over-TLS (DoT). Upstream queries are sent as unencrypted standard UDP DNS.

### 2. Caching Limitations
* **Zero Local DNS Caching:** OmniSink does not cache responses from the upstream resolver. If 100 clients query `wikipedia.org`, OmniSink makes 100 individual upstream UDP queries to `1.1.1.3`. Adding an in-memory LRU cache with TTL expiration would significantly reduce latency and bandwidth.

### 3. Record Type Handling
* **Non-A/AAAA Query Handling:** For blocked domains with queries like `MX`, `TXT`, or `CNAME`, `DnsResponseBuilder` returns a `NODATA` response (ANCOUNT=0) instead of NXDOMAIN.

### 4. Security & Administration Vulnerabilities
* **Unauthenticated Web Dashboard:** Anyone on the local network who can reach port 8080 can view all DNS queries, toggle security policies, and add arbitrary allowlist/blacklist rules.
* **CORS Open by Default:** `StatsWebServer.java#L526` sets `Access-Control-Allow-Origin: *`. A malicious website opened in an admin's browser could execute cross-origin `fetch` requests to `http://localhost:8080/api/toggle` to disable ad or phishing protection.

### 5. Identified Bugs in the Codebase
1. **NXDOMAIN False Positive in `DnsServer.java#L295`:**  
   `isUpstreamBlocked()` returns `true` if `rcode == 3`. This means any non-existent domain (a typo like `myfakewebsite12345.org`) is misclassified as an upstream security threat block.
2. **Missing Time Window Enforcement in `PolicyEngine.java#L122`:**  
   `studyStartHour` (18) and `studyEndHour` (21) exist as variables, but `evaluate()` never checks the current time. Study Mode blocks social media 24/7 whenever enabled.
3. **Runtime API Changes Are Volatile:**  
   Rules added via `POST /api/custom-rule` are not written to disk and are lost upon restart.
4. **Syntax Typo in List File (`lists/adult.txt#L38`):**  
   Contains `reality kings com` (spaces instead of dots), resulting in an unmatchable entry.

---

## 18. Prioritized Improvement Recommendations

### High Priority (Functional & Security Fixes)
1. **Fix `isUpstreamBlocked()` Logic:** Remove `rcode == 3` check from upstream block detection. Only treat queries as blocked if the upstream resolver explicitly answers with `0.0.0.0` or `::`.
2. **Persist Custom Rules to Disk:** Update `PolicyEngine.addToBlacklist()` and `addToAllowlist()` to append new domains to `lists/blacklist.txt` and `lists/allowlist.txt`.
3. **Implement Time-Window Evaluation for Study Mode:** Connect `java.time.LocalTime.now()` to `studyStartHour` and `studyEndHour` in `PolicyEngine.evaluate()`.
4. **Fix Typo in `lists/adult.txt`:** Correct `reality kings com` to `realitykings.com`.

### Medium Priority (Performance & Architecture)
5. **Implement Local In-Memory DNS Cache:** Introduce a high-concurrency cache (e.g., `ConcurrentHashMap` with TTL eviction) to cache upstream records and avoid repeated external queries.
6. **Dashboard Authentication & CSRF Protection:** Add HTTP Basic Authentication or API token validation to `/api/*` endpoints, and restrict CORS headers.
7. **EDNS0 & TCP DNS Support:** Support larger packet sizes (RFC 6891 EDNS0) and implement a TCP listener alongside UDP.

### Low Priority (User Experience)
8. **Automated List Updater:** Add a scheduled task that pulls daily blocklist updates from public feeds (e.g., StevenBlack/hosts, PhishTank, abuse.ch).
9. **Export / Import Configurations:** Allow exporting telemetry logs as CSV/JSON from the dashboard.

---

## 19. Glossary for Beginners

* **DNS (Domain Name System):** The "phonebook of the Internet." It translates human-friendly domain names (like `google.com`) into computer-readable IP addresses (like `142.250.190.46`).
* **DNS Sinkhole:** A DNS server that gives out false, unroutable IP addresses (`0.0.0.0`) for domains that are known to be malicious, unwanted, or distracting, preventing your computer from connecting to them.
* **Upstream Resolver:** A public DNS server (such as Cloudflare `1.1.1.1` or Google `8.8.8.8`) that a local DNS server asks when it does not know the answer to a query.
* **RFC 1035:** The official Internet specification written in 1987 that defines how DNS messages must be formatted into binary bytes when transmitted across networks.
* **QNAME (Question Name):** The specific domain name that a client is asking about in a DNS request.
* **QTYPE (Question Type):** The type of record requested:
  * **A Record (Type 1):** Maps a domain to an IPv4 address (`0.0.0.0`).
  * **AAAA Record (Type 28):** Maps a domain to an IPv6 address (`::`).
  * **PTR Record (Type 12):** Pointer record used for reverse DNS (translating an IP back into a domain name).
* **TTL (Time to Live):** The number of seconds a client is allowed to cache a DNS response before asking the server again. OmniSink uses 60 seconds for sinkhole answers.
* **NXDOMAIN (Non-Existent Domain):** A DNS response code (RCODE 3) indicating that the queried domain does not exist on the Internet.
* **SERVFAIL (Server Failure):** A DNS response code (RCODE 2) indicating that the DNS server suffered an internal error or could not reach upstream servers.
* **Datagram / UDP (User Datagram Protocol):** A lightweight, connectionless Internet protocol used for DNS where packets are sent quickly without the handshake overhead of TCP.
* **Ring Buffer:** A circular data structure with fixed size. When it gets full, new data simply overwrites the oldest data, ensuring memory usage never grows out of control.
* **Verdict:** The conclusion or decision reached by the `PolicyEngine` (e.g., `ALLOWED` vs `BLOCKED_AD`).

