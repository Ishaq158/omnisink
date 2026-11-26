package com.omnisink.network;

import com.omnisink.engine.PolicyEngine;
import com.omnisink.model.DnsQuery;
import com.omnisink.model.RuleVerdict;
import com.omnisink.parser.DnsParser;
import com.omnisink.web.StatsWebServer;

import java.net.*;
import java.util.concurrent.*;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * DnsServer — multithreaded UDP DNS listener and request dispatcher.
 *
 * <p>Opens a {@link DatagramSocket} on the configured port (default 53).
 * If the bind fails due to insufficient OS privileges, it automatically
 * falls back to port 5353 and logs a clear warning.
 *
 * <p>Incoming UDP datagrams are dispatched to a 20-thread fixed pool so
 * the receive loop is never blocked by policy evaluation or upstream relay
 * latency.
 *
 * <p>ANSI escape codes are used for colour-coded console output:
 * <ul>
 *   <li>Green  — {@code ALLOWED} queries forwarded upstream
 *   <li>Red    — any blocked query (threat, ad, adult, study, custom)
 * </ul>
 */
public final class DnsServer {

    private static final Logger LOG = Logger.getLogger(DnsServer.class.getName());

    // ---- ANSI colour codes --------------------------------------------------
    private static final String ANSI_RESET  = "\u001B[0m";
    private static final String ANSI_RED    = "\u001B[31m";
    private static final String ANSI_GREEN  = "\u001B[32m";
    private static final String ANSI_YELLOW = "\u001B[33m";
    private static final String ANSI_CYAN   = "\u001B[36m";

    // ---- Configuration ------------------------------------------------------
    /** Maximum DNS UDP query size we accept (RFC 1035 §2.3.4 default). */
    private static final int    RECV_BUFFER_SIZE     = 512;
    /** Worker thread pool size. */
    private static final int    THREAD_POOL_SIZE     = 20;

    // ---- Runtime state -------------------------------------------------------
    private final PolicyEngine   policyEngine;
    private final UpstreamRelay  upstreamRelay;
    private final StatsWebServer statsServer;

    private DatagramSocket   socket;
    private ExecutorService  threadPool;
    private volatile boolean running = false;
    private int              boundPort;

    // -------------------------------------------------------------- ctor

    /**
     * Constructs a DNS server with the given dependencies.
     *
     * @param preferredPort the UDP port to bind first (usually 53)
     * @param policyEngine  the policy engine for domain evaluation
     * @param upstreamRelay the upstream DNS relay for allowed queries
     * @param statsServer   the telemetry server to record each transaction
     */
    public DnsServer(int preferredPort,
                     PolicyEngine policyEngine,
                     UpstreamRelay upstreamRelay,
                     StatsWebServer statsServer) {
        this.policyEngine  = policyEngine;
        this.upstreamRelay = upstreamRelay;
        this.statsServer   = statsServer;

        // Attempt to bind, with automatic port fallback
        this.socket    = bindSocket(preferredPort);
        this.boundPort = socket.getLocalPort();
    }

    // -------------------------------------------------------------- public API

    /**
     * Starts the UDP receive loop on a dedicated daemon thread.
     * Returns immediately after launching the listener thread.
     */
    public void start() {
        if (running) {
            LOG.warning("[DnsServer] Already running — start() called twice.");
            return;
        }
        running    = true;
        threadPool = Executors.newFixedThreadPool(THREAD_POOL_SIZE, r -> {
            Thread t = new Thread(r, "omnisink-dns-worker");
            t.setDaemon(true);
            return t;
        });

        Thread listenerThread = new Thread(this::receiveLoop, "omnisink-dns-listener");
        listenerThread.setDaemon(true);
        listenerThread.start();

        System.out.println(ANSI_CYAN
            + "[DnsServer] Listening for DNS queries on UDP port " + boundPort
            + ANSI_RESET);
    }

    /**
     * Stops the server: closes the socket (which unblocks {@code socket.receive()})
     * and shuts down the thread pool, waiting up to 5 seconds for in-flight tasks.
     */
    public void stop() {
        running = false;
        if (socket != null && !socket.isClosed()) {
            socket.close();
        }
        if (threadPool != null) {
            threadPool.shutdown();
            try {
                if (!threadPool.awaitTermination(5, TimeUnit.SECONDS)) {
                    threadPool.shutdownNow();
                }
            } catch (InterruptedException ie) {
                threadPool.shutdownNow();
                Thread.currentThread().interrupt();
            }
        }
        LOG.info("[DnsServer] Stopped.");
    }

    /** Returns the UDP port the server successfully bound to. */
    public int getBoundPort() { return boundPort; }

    // -------------------------------------------------------------- private: receive loop

    /**
     * Blocking UDP receive loop.  Runs on a dedicated daemon thread.
     * For every received datagram, clones the payload and dispatches it
     * to the worker thread pool immediately — keeping this loop latency-free.
     */
    private void receiveLoop() {
        byte[] recvBuffer = new byte[RECV_BUFFER_SIZE];
        DatagramPacket inPacket = new DatagramPacket(recvBuffer, recvBuffer.length);

        while (running) {
            try {
                // Reset buffer position for each receive
                inPacket.setLength(recvBuffer.length);
                socket.receive(inPacket);

                // Clone the relevant portion of the receive buffer immediately
                // so the buffer can be safely reused for the next iteration.
                final int    packetLen  = inPacket.getLength();
                final byte[] packetData = new byte[packetLen];
                System.arraycopy(inPacket.getData(), inPacket.getOffset(),
                                 packetData, 0, packetLen);

                // Clone the source address (DatagramPacket address is reused)
                final SocketAddress clientAddress = inPacket.getSocketAddress();
                final String        clientIp      = extractIp(inPacket.getAddress());

                // Dispatch to worker pool — non-blocking
                threadPool.execute(() ->
                    handlePacket(packetData, packetLen, clientAddress, clientIp));

            } catch (SocketException se) {
                // Socket was closed by stop() — this is the normal shutdown path
                if (!running) {
                    LOG.info("[DnsServer] Socket closed — receive loop exiting.");
                } else {
                    LOG.log(Level.SEVERE, "[DnsServer] Unexpected socket error in receive loop", se);
                }
                break;
            } catch (Exception e) {
                if (running) {
                    LOG.log(Level.WARNING, "[DnsServer] Error receiving UDP datagram", e);
                }
            }
        }
    }

    // -------------------------------------------------------------- private: worker task

    /**
     * Processes a single DNS datagram: parses, evaluates policy, builds
     * response, sends it, and records telemetry.  Runs on a pool thread.
     *
     * @param packetData    cloned raw datagram bytes
     * @param length        number of valid bytes
     * @param clientAddress destination address for the response
     * @param clientIp      human-readable client IP for logging
     */
    private void handlePacket(byte[] packetData, int length,
                              SocketAddress clientAddress, String clientIp) {
        long startMs = System.currentTimeMillis();

        // ---- 1. Parse the DNS query -----------------------------------------
        DnsQuery query;
        try {
            query = DnsParser.parse(packetData, length);
        } catch (IllegalArgumentException parseEx) {
            LOG.fine("[DnsServer] Malformed DNS query from " + clientIp
                + " — dropped: " + parseEx.getMessage());
            return; // silently drop malformed datagrams
        }

        String domain = query.getDomain();

        // Local loopback PTR query (used by nslookup for server identification)
        if ("1.0.0.127.in-addr.arpa".equalsIgnoreCase(domain) && query.getQueryType() == 12) {
            byte[] response = DnsResponseBuilder.buildLocalPtrResponse(query);
            sendResponse(response, clientAddress);
            long latencyMs = System.currentTimeMillis() - startMs;
            System.out.println(ANSI_GREEN + "[LOCAL PTR] " + domain + " -> omnisink.local (" + latencyMs + "ms)" + ANSI_RESET);
            statsServer.recordQuery(clientIp, domain, RuleVerdict.ALLOWED, latencyMs);
            return;
        }

        // Single-label domain check: names that contain no dot (e.g. "facebook")
        if (!domain.contains(".")) {
            byte[] response = DnsResponseBuilder.buildNxdomainResponse(query);
            sendResponse(response, clientAddress);
            long latencyMs = System.currentTimeMillis() - startMs;
            System.out.println(ANSI_YELLOW
                + "[INVALID DOMAIN] " + domain
                + " from " + clientIp
                + " (" + latencyMs + "ms)"
                + ANSI_RESET);
            statsServer.recordQuery(clientIp, domain, RuleVerdict.INVALID_DOMAIN, latencyMs);
            return;
        }

        // ---- 2. Evaluate policy ---------------------------------------------
        RuleVerdict verdict = policyEngine.evaluate(domain);

        // ---- 3. Build and send response -------------------------------------
        long latencyMs;
        if (verdict.isBlocked()) {
            // Sinkhole: respond with 0.0.0.0 immediately — no upstream contact
            byte[] response = DnsResponseBuilder.buildSinkholeResponse(query, packetData);
            sendResponse(response, clientAddress);
            latencyMs = System.currentTimeMillis() - startMs;

            // ANSI red console log
            System.out.println(ANSI_RED
                + "[BLOCKED - " + verdict.getLabel() + "]"
                + ANSI_RESET
                + " " + domain
                + " from " + clientIp
                + " (" + latencyMs + "ms)");

        } else {
            // Relay to upstream resolver (Tier 2: Cloudflare Security 1.1.1.3)
            byte[] upstreamResponse = upstreamRelay.forward(packetData, length);
            latencyMs = System.currentTimeMillis() - startMs;

            if (upstreamResponse != null) {
                sendResponse(upstreamResponse, clientAddress);

                // Check if upstream returned a block response (0.0.0.0, ::, or NXDOMAIN)
                if (isUpstreamBlocked(upstreamResponse)) {
                    verdict = RuleVerdict.BLOCKED_UPSTREAM;
                    System.out.println(ANSI_RED
                        + "[BLOCKED - " + verdict.getLabel() + "]"
                        + ANSI_RESET
                        + " " + domain
                        + " from " + clientIp
                        + " (" + latencyMs + "ms)");
                } else {
                    // ANSI green console log
                    System.out.println(ANSI_GREEN
                        + "[ALLOWED]"
                        + ANSI_RESET
                        + " " + domain
                        + " from " + clientIp
                        + " (" + latencyMs + "ms)");
                }
            }
        }

        // ---- 4. Record telemetry --------------------------------------------
        statsServer.recordQuery(clientIp, domain, verdict, latencyMs);
    }

    // -------------------------------------------------------------- private helpers

    /**
     * Inspects an upstream DNS response to determine if the upstream resolver
     * (Cloudflare Security 1.1.1.3) sinkholed or blocked the query.
     *
     * <p>Cloudflare 1.1.1.3 blocks malware, phishing, and adult domains by
     * returning {@code 0.0.0.0} (IPv4 A) or {@code ::} (IPv6 AAAA), or in
     * certain configurations an NXDOMAIN response.
     *
     * @param buffer the raw upstream response packet bytes
     * @return {@code true} if the response indicates an upstream block
     */
    private static boolean isUpstreamBlocked(byte[] buffer) {
        if (buffer == null || buffer.length < 12) {
            return false;
        }

        int flags   = ((buffer[2] & 0xFF) << 8) | (buffer[3] & 0xFF);
        int rcode   = flags & 0x0F;
        int qdCount = ((buffer[4] & 0xFF) << 8) | (buffer[5] & 0xFF);
        int anCount = ((buffer[6] & 0xFF) << 8) | (buffer[7] & 0xFF);

        // Check if upstream returned NXDOMAIN (RCODE = 3)
        if (rcode == 3) {
            return true;
        }

        // Check answer records for 0.0.0.0 (A) or :: (AAAA)
        if (anCount > 0) {
            int length = buffer.length;
            int idx = 12; // Skip 12-byte header

            try {
                // Skip Question section
                for (int q = 0; q < qdCount; q++) {
                    while (idx < length) {
                        int labelLen = buffer[idx] & 0xFF;
                        if ((labelLen & 0xC0) == 0xC0) {
                            idx += 2; // Compression pointer
                            break;
                        }
                        idx++;
                        if (labelLen == 0) break;
                        idx += labelLen;
                    }
                    idx += 4; // Skip QTYPE (2) + QCLASS (2)
                }

                // Scan Answer section
                for (int a = 0; a < anCount; a++) {
                    if (idx >= length) break;
                    // Skip NAME
                    while (idx < length) {
                        int labelLen = buffer[idx] & 0xFF;
                        if ((labelLen & 0xC0) == 0xC0) {
                            idx += 2; // Compression pointer
                            break;
                        }
                        idx++;
                        if (labelLen == 0) break;
                        idx += labelLen;
                    }

                    if (idx + 10 > length) break;
                    int type     = ((buffer[idx]     & 0xFF) << 8) | (buffer[idx + 1] & 0xFF);
                    int rdLength = ((buffer[idx + 8] & 0xFF) << 8) | (buffer[idx + 9] & 0xFF);
                    idx += 10; // Skip TYPE (2), CLASS (2), TTL (4), RDLENGTH (2)

                    if (idx + rdLength > length) break;

                    // Check A record (type 1, rdLength 4) for 0.0.0.0
                    if (type == 1 && rdLength == 4) {
                        if (buffer[idx] == 0 && buffer[idx + 1] == 0 && buffer[idx + 2] == 0 && buffer[idx + 3] == 0) {
                            return true;
                        }
                    }

                    // Check AAAA record (type 28, rdLength 16) for :: (all 16 bytes 0)
                    if (type == 28 && rdLength == 16) {
                        boolean allZero = true;
                        for (int i = 0; i < 16; i++) {
                            if (buffer[idx + i] != 0) {
                                allZero = false;
                                break;
                            }
                        }
                        if (allZero) return true;
                    }

                    idx += rdLength;
                }
            } catch (Exception ignored) {
                // Defensive fallback
            }
        }

        return false;
    }

    /**
     * Sends a raw byte array as a UDP datagram to {@code destination}.
     * Errors are logged but never propagated — a failed send is non-fatal.
     */
    private void sendResponse(byte[] responseData, SocketAddress destination) {
        try {
            DatagramPacket outPacket = new DatagramPacket(
                responseData, responseData.length, destination);
            socket.send(outPacket);
        } catch (Exception e) {
            LOG.log(Level.WARNING, "[DnsServer] Failed to send response to " + destination, e);
        }
    }

    /**
     * Attempts to bind a {@link DatagramSocket} to {@code preferredPort}.
     * On a permission or bind failure, falls back to {@link #FALLBACK_PORT}.
     *
     * @param preferredPort the first port to attempt
     * @return a bound, open {@link DatagramSocket}
     * @throws RuntimeException if even the fallback port cannot be bound
     */
    private static DatagramSocket bindSocket(int preferredPort) {
        // Cascade through fallback ports if the preferred one is unavailable
        int[] candidates = { preferredPort, 5353, 15353, 15354, 15355 };

        for (int port : candidates) {
            try {
                DatagramSocket s = new DatagramSocket(port);
                if (port == preferredPort) {
                    System.out.println(ANSI_CYAN
                        + "[DnsServer] Successfully bound to UDP port " + port
                        + ANSI_RESET);
                } else {
                    System.out.println(ANSI_YELLOW
                        + "[WARN] Port " + preferredPort
                        + " unavailable — fell back to port " + port + "."
                        + ANSI_RESET);
                }
                return s;
            } catch (SocketException e) {
                if (port == preferredPort) {
                    System.out.println(ANSI_YELLOW
                        + "[WARN] Port " + preferredPort
                        + " requires administrator/root privileges or is already in use: "
                        + e.getMessage() + ANSI_RESET);
                } else {
                    System.out.println(ANSI_YELLOW
                        + "[WARN] Port " + port + " also in use, trying next fallback..."
                        + ANSI_RESET);
                }
            }
        }

        throw new RuntimeException(
            "Cannot bind DNS socket: all candidate ports "
            + java.util.Arrays.toString(candidates) + " are unavailable.");
    }

    /** Extracts a dotted-decimal IP string from an {@link InetAddress}. */
    private static String extractIp(InetAddress address) {
        if (address == null) return "unknown";
        String host = address.getHostAddress();
        // Strip IPv6 scope ID if present (e.g. "fe80::1%eth0" → "fe80::1")
        int scopeIdx = host.indexOf('%');
        return (scopeIdx >= 0) ? host.substring(0, scopeIdx) : host;
    }
}
