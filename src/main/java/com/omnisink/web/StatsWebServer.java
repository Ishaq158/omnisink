package com.omnisink.web;

import com.omnisink.engine.PolicyEngine;
import com.omnisink.model.QueryRecord;
import com.omnisink.model.RuleVerdict;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.*;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * StatsWebServer — embedded HTTP dashboard and REST API powered by the JDK's
 * built-in {@link com.sun.net.httpserver.HttpServer}.
 *
 * <p>Endpoints:
 * <ul>
 *   <li>{@code GET  /}                — serves the single-page HTML dashboard
 *   <li>{@code GET  /api/stats}       — JSON telemetry snapshot
 *   <li>{@code POST /api/toggle}      — flips a policy feature flag
 *   <li>{@code POST /api/custom-rule} — adds a domain to blacklist or allowlist
 * </ul>
 *
 * <p>All shared state (counters, ring-buffer) is thread-safe.
 */
public final class StatsWebServer {

    private static final Logger LOG = Logger.getLogger(StatsWebServer.class.getName());

    // ---- Atomic telemetry counters -------------------------------------------
    private final AtomicLong totalQueries    = new AtomicLong(0);
    private final AtomicLong allowedQueries  = new AtomicLong(0);
    private final AtomicLong blockedQueries  = new AtomicLong(0);
    private final AtomicLong adsBlocked      = new AtomicLong(0);
    private final AtomicLong phishingBlocked = new AtomicLong(0);
    private final AtomicLong adultBlocked    = new AtomicLong(0);
    private final AtomicLong studyBlocked    = new AtomicLong(0);
    private final AtomicLong customBlocked   = new AtomicLong(0);
    private final AtomicLong upstreamBlocked = new AtomicLong(0);

    /** Monotonically increasing query sequence number. */
    private final AtomicLong querySequence = new AtomicLong(0);

    /** Server start timestamp for uptime calculation. */
    private final long startTimeMs = System.currentTimeMillis();

    // ---- Ring buffer for recent queries -------------------------------------
    /** Maximum number of recent queries kept in the ring buffer. */
    private static final int RING_BUFFER_SIZE = 50;

    /**
     * Thread-safe ring buffer backed by a fixed-capacity {@link ArrayDeque}
     * guarded by a {@link java.util.concurrent.locks.ReentrantLock}.
     * We use explicit locking rather than {@code CopyOnWriteArrayList} to avoid
     * re-copying the entire list on every record insertion.
     */
    private final Deque<QueryRecord> recentQueries = new ArrayDeque<>(RING_BUFFER_SIZE + 1);
    private final java.util.concurrent.locks.ReentrantLock ringLock =
        new java.util.concurrent.locks.ReentrantLock();

    // ---- HTTP server and policy engine references ---------------------------
    private final HttpServer httpServer;
    private final PolicyEngine policyEngine;
    private final int webPort;

    /** Formatter for the "HH:mm:ss" display time in {@link QueryRecord}. */
    private static final DateTimeFormatter TIME_FMT =
        DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    // -------------------------------------------------------------- ctor

    /**
     * Creates and configures (but does not yet start) the HTTP server.
     *
     * @param webPort      TCP port for the embedded HTTP server (default 8080)
     * @param policyEngine the live policy engine to read / mutate
     * @throws IOException if the HTTP server socket cannot be opened
     */
    public StatsWebServer(int webPort, PolicyEngine policyEngine) throws IOException {
        this.webPort      = webPort;
        this.policyEngine = policyEngine;
        this.httpServer   = HttpServer.create(new InetSocketAddress(webPort), 0);

        // Register route handlers
        httpServer.createContext("/",                this::handleDashboard);
        httpServer.createContext("/logo.png",        this::handleLogo);
        httpServer.createContext("/web/logo.png",    this::handleLogo);
        httpServer.createContext("/api/stats",       this::handleStats);
        httpServer.createContext("/api/toggle",      this::handleToggle);
        httpServer.createContext("/api/custom-rule", this::handleCustomRule);

        // Use a cached thread pool so concurrent API calls don't queue up
        httpServer.setExecutor(Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "omnisink-http-worker");
            t.setDaemon(true);
            return t;
        }));
    }

    // -------------------------------------------------------------- lifecycle

    /**
     * Starts the embedded HTTP server.  Call once after construction.
     */
    public void start() {
        httpServer.start();
        LOG.info("[StatsWebServer] Dashboard listening on http://localhost:" + webPort);
    }

    /**
     * Stops the embedded HTTP server, waiting up to 2 seconds for in-flight
     * requests to complete.
     */
    public void stop() {
        httpServer.stop(2);
        LOG.info("[StatsWebServer] HTTP server stopped.");
    }

    // -------------------------------------------------------------- telemetry

    /**
     * Records a completed DNS transaction.  Updates atomic counters and appends
     * a {@link QueryRecord} to the ring buffer.  This method is called from
     * DNS worker threads and must be fast and non-blocking.
     *
     * @param clientIp  dotted-decimal client IP address
     * @param domain    queried domain name
     * @param verdict   policy decision
     * @param latencyMs round-trip processing time in milliseconds
     */
    public void recordQuery(String clientIp, String domain, RuleVerdict verdict, long latencyMs) {
        long id        = querySequence.incrementAndGet();
        long nowMs     = System.currentTimeMillis();
        String fmtTime = TIME_FMT.format(Instant.ofEpochMilli(nowMs));

        // Update counters
        totalQueries.incrementAndGet();
        if (verdict.isBlocked()) {
            blockedQueries.incrementAndGet();
            switch (verdict) {
                case BLOCKED_AD:       adsBlocked.incrementAndGet();      break;
                case BLOCKED_PHISHING: phishingBlocked.incrementAndGet(); break;
                case BLOCKED_ADULT:    adultBlocked.incrementAndGet();    break;
                case BLOCKED_STUDY:    studyBlocked.incrementAndGet();    break;
                case BLOCKED_CUSTOM:   customBlocked.incrementAndGet();   break;
                case BLOCKED_UPSTREAM: upstreamBlocked.incrementAndGet(); break;
                default: break;
            }
        } else {
            allowedQueries.incrementAndGet();
        }

        // Append to ring buffer
        QueryRecord record = new QueryRecord(id, nowMs, fmtTime, clientIp, domain, verdict, latencyMs);
        ringLock.lock();
        try {
            recentQueries.addLast(record);
            if (recentQueries.size() > RING_BUFFER_SIZE) {
                recentQueries.removeFirst();
            }
        } finally {
            ringLock.unlock();
        }
    }

    // -------------------------------------------------------------- HTTP handlers

    /** Serves the HTML dashboard from the classpath or filesystem. */
    private void handleDashboard(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        if (path != null && path.endsWith("logo.png")) {
            handleLogo(exchange);
            return;
        }

        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendResponse(exchange, 405, "text/plain", "Method Not Allowed");
            return;
        }

        byte[] htmlBytes = loadHtmlDashboard();
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
        exchange.sendResponseHeaders(200, htmlBytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(htmlBytes);
        }
    }

    /** Serves logo.png with image/png MIME header. */
    private void handleLogo(HttpExchange exchange) throws IOException {
        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendResponse(exchange, 405, "text/plain", "Method Not Allowed");
            return;
        }

        byte[] logoBytes = loadLogo();
        if (logoBytes != null && logoBytes.length > 0) {
            exchange.getResponseHeaders().set("Content-Type", "image/png");
            exchange.getResponseHeaders().set("Cache-Control", "public, max-age=86400");
            exchange.sendResponseHeaders(200, logoBytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(logoBytes);
            }
        } else {
            sendResponse(exchange, 404, "text/plain", "Logo Not Found");
        }
    }

    /** Serves a JSON telemetry snapshot for the dashboard poller. */
    private void handleStats(HttpExchange exchange) throws IOException {
        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendResponse(exchange, 405, "text/plain", "Method Not Allowed");
            return;
        }

        long total   = totalQueries.get();
        long allowed = allowedQueries.get();
        long blocked = blockedQueries.get();
        double ratio = (total > 0) ? (blocked * 100.0 / total) : 0.0;
        // Round to one decimal place
        ratio = Math.round(ratio * 10.0) / 10.0;

        long uptimeSec = (System.currentTimeMillis() - startTimeMs) / 1000;

        // Collect recent queries snapshot (newest-first for display)
        List<QueryRecord> snapshot = getRecentSnapshot();
        // Reverse so newest appears first in the table
        Collections.reverse(snapshot);

        StringBuilder recentJson = new StringBuilder("[");
        for (int i = 0; i < snapshot.size(); i++) {
            if (i > 0) recentJson.append(',');
            recentJson.append(snapshot.get(i).toJson());
        }
        recentJson.append(']');

        String json = "{"
            + "\"totalQueries\":"   + total                          + ","
            + "\"allowedQueries\":" + allowed                        + ","
            + "\"blockedQueries\":" + blocked                        + ","
            + "\"blockRatio\":"     + ratio                          + ","
            + "\"uptimeSeconds\":"  + uptimeSec                      + ","
            + "\"categories\":{"
                + "\"ads\":"       + adsBlocked.get()      + ","
                + "\"phishing\":" + phishingBlocked.get() + ","
                + "\"adult\":"     + adultBlocked.get()    + ","
                + "\"study\":"     + studyBlocked.get()    + ","
                + "\"custom\":"    + customBlocked.get()   + ","
                + "\"upstream\":"  + upstreamBlocked.get()
            + "},"
            + "\"policies\":{"
                + "\"blockAds\":"      + policyEngine.isBlockAds()      + ","
                + "\"blockPhishing\":" + policyEngine.isBlockPhishing() + ","
                + "\"blockAdult\":"    + policyEngine.isBlockAdult()    + ","
                + "\"studyMode\":"     + policyEngine.isStudyMode()
            + "},"
            + "\"recentQueries\":"  + recentJson
            + "}";

        sendJsonResponse(exchange, 200, json);
    }

    /**
     * Handles {@code POST /api/toggle?feature=blockAds&enabled=true}.
     * Also accepts JSON body {@code {"feature":"blockAds","enabled":true}}.
     */
    private void handleToggle(HttpExchange exchange) throws IOException {
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendResponse(exchange, 405, "text/plain", "Method Not Allowed");
            return;
        }

        // Try query-string params first, then fall back to body parsing
        Map<String, String> params = parseQueryString(exchange.getRequestURI());
        if (params.isEmpty()) {
            // Read body and parse as simple key=value URL-encoded or JSON
            String body = readBody(exchange);
            params = parseBodyParams(body);
        }

        String feature = params.getOrDefault("feature", "").trim();
        String enabledStr = params.getOrDefault("enabled", "true").trim();
        boolean enabled = "true".equalsIgnoreCase(enabledStr) || "1".equals(enabledStr);

        boolean found = true;
        switch (feature.toLowerCase(java.util.Locale.ROOT)) {
            case "blockads":       policyEngine.setBlockAds(enabled);      break;
            case "blockphishing":  policyEngine.setBlockPhishing(enabled); break;
            case "blockadult":     policyEngine.setBlockAdult(enabled);    break;
            case "studymode":      policyEngine.setStudyMode(enabled);     break;
            default:
                found = false;
                LOG.warning("[StatsWebServer] Unknown toggle feature: " + feature);
        }

        if (found) {
            LOG.info("[StatsWebServer] Toggle: " + feature + " → " + enabled);
            sendJsonResponse(exchange, 200, "{\"status\":\"ok\",\"feature\":\"" + feature + "\",\"enabled\":" + enabled + "}");
        } else {
            sendJsonResponse(exchange, 400, "{\"status\":\"error\",\"message\":\"Unknown feature: " + feature + "\"}");
        }
    }

    /**
     * Handles {@code POST /api/custom-rule?domain=test.com&type=blacklist|allowlist}.
     */
    private void handleCustomRule(HttpExchange exchange) throws IOException {
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendResponse(exchange, 405, "text/plain", "Method Not Allowed");
            return;
        }

        Map<String, String> params = parseQueryString(exchange.getRequestURI());
        if (params.isEmpty()) {
            String body = readBody(exchange);
            params = parseBodyParams(body);
        }

        String domain = params.getOrDefault("domain", "").trim().toLowerCase(java.util.Locale.ROOT);
        String type   = params.getOrDefault("type",   "blacklist").trim().toLowerCase(java.util.Locale.ROOT);

        if (domain.isEmpty()) {
            sendJsonResponse(exchange, 400, "{\"status\":\"error\",\"message\":\"Missing domain parameter\"}");
            return;
        }

        switch (type) {
            case "blacklist":
                policyEngine.addToBlacklist(domain);
                LOG.info("[StatsWebServer] Added to blacklist via API: " + domain);
                sendJsonResponse(exchange, 200, "{\"status\":\"added\",\"domain\":\"" + domain + "\",\"list\":\"blacklist\"}");
                break;
            case "allowlist":
                policyEngine.addToAllowlist(domain);
                LOG.info("[StatsWebServer] Added to allowlist via API: " + domain);
                sendJsonResponse(exchange, 200, "{\"status\":\"added\",\"domain\":\"" + domain + "\",\"list\":\"allowlist\"}");
                break;
            default:
                sendJsonResponse(exchange, 400, "{\"status\":\"error\",\"message\":\"type must be 'blacklist' or 'allowlist'\"}");
        }
    }

    // -------------------------------------------------------------- private helpers

    /**
     * Loads the HTML dashboard from the classpath resource {@code web/index.html},
     * falling back to the filesystem path {@code src/main/resources/web/index.html}.
     */
    private byte[] loadHtmlDashboard() {
        // 1. Try classpath (works when running from a JAR)
        InputStream classpathStream = getClass().getClassLoader()
            .getResourceAsStream("web/index.html");
        if (classpathStream != null) {
            try (classpathStream) {
                return classpathStream.readAllBytes();
            } catch (IOException e) {
                LOG.log(Level.WARNING, "Failed to read index.html from classpath", e);
            }
        }

        // 2. Try filesystem (works during development / compilation)
        File[] candidates = {
            new File("src/main/resources/web/index.html"),
            new File("web/index.html"),
            new File("index.html")
        };
        for (File f : candidates) {
            if (f.exists()) {
                try {
                    return java.nio.file.Files.readAllBytes(f.toPath());
                } catch (IOException e) {
                    LOG.log(Level.WARNING, "Failed to read index.html from: " + f.getAbsolutePath(), e);
                }
            }
        }

        // 3. Fallback: return a minimal error page
        String fallback = "<html><body><h1>OmniSink</h1>"
            + "<p>Dashboard not found. Place index.html at "
            + "<code>src/main/resources/web/index.html</code> and restart.</p></body></html>";
        return fallback.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Loads logo.png from classpath (web/logo.png) or filesystem
     * (src/main/resources/web/logo.png).
     */
    private byte[] loadLogo() {
        // 1. Try classpath
        InputStream classpathStream = getClass().getClassLoader()
            .getResourceAsStream("web/logo.png");
        if (classpathStream != null) {
            try (classpathStream) {
                return classpathStream.readAllBytes();
            } catch (IOException e) {
                LOG.log(Level.WARNING, "Failed to read logo.png from classpath", e);
            }
        }

        // 2. Try filesystem
        File[] candidates = {
            new File("src/main/resources/web/logo.png"),
            new File("web/logo.png"),
            new File("logo.png"),
            new File("target/classes/web/logo.png"),
            new File("target/classes/logo.png")
        };
        for (File f : candidates) {
            if (f.exists()) {
                try {
                    return java.nio.file.Files.readAllBytes(f.toPath());
                } catch (IOException e) {
                    LOG.log(Level.WARNING, "Failed to read logo.png from: " + f.getAbsolutePath(), e);
                }
            }
        }
        return null;
    }

    /** Returns a snapshot of the ring buffer contents as a new {@link ArrayList}. */
    private List<QueryRecord> getRecentSnapshot() {
        ringLock.lock();
        try {
            return new ArrayList<>(recentQueries);
        } finally {
            ringLock.unlock();
        }
    }

    /** Parses URL query-string parameters from the request URI. */
    private static Map<String, String> parseQueryString(URI uri) {
        Map<String, String> map = new LinkedHashMap<>();
        String query = uri.getRawQuery();
        if (query == null || query.isEmpty()) return map;

        for (String pair : query.split("&")) {
            int eqIdx = pair.indexOf('=');
            if (eqIdx < 0) {
                map.put(urlDecode(pair), "");
            } else {
                map.put(urlDecode(pair.substring(0, eqIdx)),
                        urlDecode(pair.substring(eqIdx + 1)));
            }
        }
        return map;
    }

    /**
     * Parses a request body in either {@code key=value&key=value} (URL-encoded)
     * or a minimal JSON object format ({@code {"key":"value","key2":true}}).
     */
    private static Map<String, String> parseBodyParams(String body) {
        Map<String, String> map = new LinkedHashMap<>();
        if (body == null || body.isBlank()) return map;

        body = body.trim();

        // Detect JSON object
        if (body.startsWith("{")) {
            // Minimal JSON parser: extract string/boolean values for known flat objects
            // Remove surrounding braces
            body = body.substring(1, body.length() - 1).trim();
            // Split by commas (naive, but sufficient for flat objects with simple values)
            for (String pair : body.split(",")) {
                pair = pair.trim();
                // Match "key":"value"  or  "key":true/false
                int colonIdx = pair.indexOf(':');
                if (colonIdx < 0) continue;
                String key = pair.substring(0, colonIdx).trim()
                    .replace("\"", "").replace("'", "");
                String value = pair.substring(colonIdx + 1).trim()
                    .replace("\"", "").replace("'", "");
                map.put(key, value);
            }
        } else {
            // URL-encoded form body
            for (String pair : body.split("&")) {
                int eqIdx = pair.indexOf('=');
                if (eqIdx < 0) {
                    map.put(urlDecode(pair), "");
                } else {
                    map.put(urlDecode(pair.substring(0, eqIdx)),
                            urlDecode(pair.substring(eqIdx + 1)));
                }
            }
        }
        return map;
    }

    /** Minimal URL decoder: replaces {@code +} with space and decodes {@code %XX} sequences. */
    private static String urlDecode(String s) {
        if (s == null) return "";
        try {
            return java.net.URLDecoder.decode(s, "UTF-8");
        } catch (UnsupportedEncodingException e) {
            return s; // UTF-8 is always supported
        }
    }

    /** Reads the entire request body as a UTF-8 string (max 4096 bytes). */
    private static String readBody(HttpExchange exchange) {
        try (InputStream is = exchange.getRequestBody()) {
            byte[] buffer = new byte[4096];
            int read = is.read(buffer);
            if (read <= 0) return "";
            return new String(buffer, 0, read, StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "";
        }
    }

    /** Sends a UTF-8 text response with the given status code and content type. */
    private static void sendResponse(HttpExchange exchange, int status,
                                     String contentType, String body) throws IOException {
        // CORS headers for development convenience
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        exchange.getResponseHeaders().set("Content-Type", contentType + "; charset=UTF-8");
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    /** Sends a UTF-8 JSON response. */
    private static void sendJsonResponse(HttpExchange exchange, int status, String json) throws IOException {
        sendResponse(exchange, status, "application/json", json);
    }

    // ---------------------------------------------------------------- accessors

    public long getTotalQueries()    { return totalQueries.get();    }
    public long getAllowedQueries()  { return allowedQueries.get();  }
    public long getBlockedQueries()  { return blockedQueries.get();  }
    public long getAdsBlocked()      { return adsBlocked.get();      }
    public long getPhishingBlocked() { return phishingBlocked.get(); }
    public long getAdultBlocked()    { return adultBlocked.get();    }
    public long getStudyBlocked()    { return studyBlocked.get();    }
    public long getCustomBlocked()   { return customBlocked.get();   }
    public long getUpstreamBlocked() { return upstreamBlocked.get(); }
    public int  getWebPort()         { return webPort;               }
}
