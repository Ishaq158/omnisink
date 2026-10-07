package com.omnisink;

import com.omnisink.engine.PolicyEngine;
import com.omnisink.engine.RuleManager;
import com.omnisink.network.DnsServer;
import com.omnisink.network.UpstreamRelay;
import com.omnisink.web.StatsWebServer;

import java.io.File;
import java.io.IOException;
import java.util.logging.ConsoleHandler;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;

/**
 * Main — application entry point for OmniSink.
 *
 * <p>
 * Execution flow:
 * <ol>
 * <li>Print ANSI ASCII art banner
 * <li>Parse command-line arguments ({@code --dns-port}, {@code --web-port},
 * {@code --upstream})
 * <li>Configure JUL logging
 * <li>Load rule files via {@link RuleManager}
 * <li>Populate {@link PolicyEngine}
 * <li>Start {@link StatsWebServer} (HTTP dashboard)
 * <li>Start {@link DnsServer} (UDP DNS listener)
 * <li>Print operational usage instructions
 * <li>Register JVM shutdown hook for graceful teardown
 * </ol>
 */
public final class Main {

    // ---- ANSI escape codes --------------------------------------------------
    private static final String ANSI_RESET = "\u001B[0m";
    private static final String ANSI_BOLD = "\u001B[1m";
    private static final String ANSI_CYAN = "\u001B[36m";
    private static final String ANSI_GREEN = "\u001B[32m";
    private static final String ANSI_YELLOW = "\u001B[33m";
    private static final String ANSI_MAGENTA = "\u001B[35m";
    private static final String ANSI_BLUE = "\u001B[34m";

    // ---- Default configuration ----------------------------------------------
    private static int dnsPort = 53;
    private static int webPort = 8080;
    private static String primaryUpstream = "1.1.1.3";

    /** Private constructor — utility entry-point class. */
    private Main() {
    }

    // -------------------------------------------------------------- main

    public static void main(String[] args) throws IOException {

        // ---- 1. Configure logging -------------------------------------------
        configureLogging();

        // ---- 2. Print ASCII banner ------------------------------------------
        printBanner();

        // ---- 3. Parse command-line arguments --------------------------------
        parseArgs(args);

        // ---- 4. Validate lists directory ------------------------------------
        File listsDir = new File("lists");
        if (!listsDir.exists() || !listsDir.isDirectory()) {
            System.out.println(ANSI_YELLOW
                    + "[WARN] 'lists/' directory not found in the working directory: "
                    + new File(".").getAbsolutePath()
                    + "\n       Domain blocking will be inactive until lists are present."
                    + ANSI_RESET);
            listsDir.mkdirs();
        }

        // ---- 5. Load domain lists -------------------------------------------
        System.out.println(ANSI_CYAN + "[Init] Loading domain rule lists..." + ANSI_RESET);
        RuleManager ruleManager = new RuleManager(listsDir);
        ruleManager.loadAll();

        // ---- 6. Initialise PolicyEngine -------------------------------------
        System.out.println(ANSI_CYAN + "[Init] Initialising policy engine..." + ANSI_RESET);
        PolicyEngine policyEngine = new PolicyEngine();
        policyEngine.loadFromRuleManager(ruleManager);

        // ---- 7. Start StatsWebServer ----------------------------------------
        System.out.println(ANSI_CYAN + "[Init] Starting web dashboard on port " + webPort + "..." + ANSI_RESET);
        StatsWebServer statsServer = new StatsWebServer(webPort, policyEngine);
        statsServer.start();

        // ---- 8. Initialise UpstreamRelay ------------------------------------
        System.out.println(ANSI_CYAN
                + "[Init] Upstream resolver: " + primaryUpstream + ":53 (Cloudflare Security), 1.0.0.3:53 (fallback)"
                + ANSI_RESET);
        UpstreamRelay upstreamRelay = new UpstreamRelay(primaryUpstream, "1.0.0.3");

        // ---- 9. Start DnsServer ---------------------------------------------
        System.out
                .println(ANSI_CYAN + "[Init] Starting DNS sinkhole server on UDP port " + dnsPort + "..." + ANSI_RESET);
        DnsServer dnsServer = new DnsServer(dnsPort, policyEngine, upstreamRelay, statsServer);
        dnsServer.start();

        // ---- 10. Register JVM shutdown hook ----------------------------------
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("\n" + ANSI_YELLOW + "[Shutdown] Ctrl+C received — stopping OmniSink..." + ANSI_RESET);
            dnsServer.stop();
            statsServer.stop();
            System.out.println(ANSI_GREEN + "[Shutdown] OmniSink stopped cleanly." + ANSI_RESET);
        }, "omnisink-shutdown-hook"));

        // ---- 11. Print operational instructions -----------------------------
        printOperationalInfo(dnsServer.getBoundPort(), webPort);

        // ---- 12. Keep the main thread alive ---------------------------------
        // The DNS listener and HTTP server run on daemon threads; we must
        // block the main thread to prevent the JVM from exiting.
        try {
            Thread.currentThread().join(); // blocks forever until JVM shutdown
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    // -------------------------------------------------------------- private
    // helpers

    /** Configures JUL (java.util.logging) to use a concise single-line format. */
    private static void configureLogging() {
        // Use a concise format: "LEVEL ClassName — message"
        System.setProperty("java.util.logging.SimpleFormatter.format",
                "%4$-7s [%2$s] %5$s%6$s%n");

        Logger rootLogger = Logger.getLogger("");
        // Remove default handlers and install our configured one
        for (var h : rootLogger.getHandlers()) {
            rootLogger.removeHandler(h);
        }
        ConsoleHandler handler = new ConsoleHandler();
        handler.setFormatter(new SimpleFormatter());
        handler.setLevel(Level.WARNING); // Only show warnings+ in the console
        rootLogger.addHandler(handler);
        rootLogger.setLevel(Level.WARNING);
    }

    /**
     * Parses {@code --dns-port N}, {@code --web-port N}, {@code --upstream IP}
     * flags.
     */
    private static void parseArgs(String[] args) {
        for (int i = 0; i < args.length - 1; i++) {
            switch (args[i].toLowerCase()) {
                case "--dns-port":
                    try {
                        dnsPort = Integer.parseInt(args[++i]);
                    } catch (NumberFormatException e) {
                        System.err
                                .println("[WARN] Invalid --dns-port value: " + args[i] + " — using default " + dnsPort);
                    }
                    break;
                case "--web-port":
                    try {
                        webPort = Integer.parseInt(args[++i]);
                    } catch (NumberFormatException e) {
                        System.err
                                .println("[WARN] Invalid --web-port value: " + args[i] + " — using default " + webPort);
                    }
                    break;
                case "--upstream":
                    primaryUpstream = args[++i];
                    break;
                default:
                    // Unknown flag — skip
                    break;
            }
        }
    }

    /** Prints the OmniSink ANSI ASCII art banner to stdout. */
    private static void printBanner() {
        System.out.println();
        System.out.println(ANSI_CYAN + ANSI_BOLD
                + "  ██████╗ ███╗   ███╗███╗   ██╗██╗███████╗██╗███╗   ██╗██╗  ██╗" + ANSI_RESET);
        System.out.println(ANSI_CYAN + ANSI_BOLD
                + " ██╔═══██╗████╗ ████║████╗  ██║██║██╔════╝██║████╗  ██║██║ ██╔╝" + ANSI_RESET);
        System.out.println(ANSI_GREEN + ANSI_BOLD
                + " ██║   ██║██╔████╔██║██╔██╗ ██║██║███████╗██║██╔██╗ ██║█████╔╝ " + ANSI_RESET);
        System.out.println(ANSI_GREEN + ANSI_BOLD
                + " ██║   ██║██║╚██╔╝██║██║╚██╗██║██║╚════██║██║██║╚██╗██║██╔═██╗ " + ANSI_RESET);
        System.out.println(ANSI_MAGENTA + ANSI_BOLD
                + " ╚██████╔╝██║ ╚═╝ ██║██║ ╚████║██║███████║██║██║ ╚████║██║  ██╗" + ANSI_RESET);
        System.out.println(ANSI_MAGENTA + ANSI_BOLD
                + "  ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═══╝╚═╝╚══════╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝" + ANSI_RESET);
        System.out.println();
        System.out.println(ANSI_BOLD
                + "  Policy-Driven DNS Sinkhole & Multi-Category Network Security Gateway"
                + ANSI_RESET);
        System.out.println(ANSI_BLUE
                + "  Version 1.0.0  |  Zero-Dependency Java 17+  |  RFC 1035 Compliant"
                + ANSI_RESET);
        System.out.println(ANSI_BLUE
                + "  ─────────────────────────────────────────────────────────────────"
                + ANSI_RESET);
        System.out.println();
    }

    /** Prints the post-startup operational instructions to stdout. */
    private static void printOperationalInfo(int actualDnsPort, int actualWebPort) {
        System.out.println();
        System.out.println(ANSI_GREEN + ANSI_BOLD + "  ✔  OmniSink is running!" + ANSI_RESET);
        System.out.println();
        System.out.println(ANSI_BOLD + "  Web Dashboard:" + ANSI_RESET);
        System.out.println(ANSI_CYAN + "      http://localhost:" + actualWebPort + ANSI_RESET);
        System.out.println();
        System.out.println(ANSI_BOLD + "  DNS Port: " + ANSI_RESET
                + ANSI_CYAN + actualDnsPort + ANSI_RESET);
        System.out.println();
        System.out.println(ANSI_BOLD + "  Test with nslookup:" + ANSI_RESET);
        System.out.println(ANSI_YELLOW
                + "      # Should be BLOCKED → 0.0.0.0"
                + ANSI_RESET);
        System.out.println("      nslookup -port=" + actualDnsPort + " doubleclick.net 127.0.0.1");
        System.out.println("      nslookup -port=" + actualDnsPort + " free-vbucks-login.com 127.0.0.1");
        System.out.println();
        System.out.println(ANSI_YELLOW
                + "      # Should be ALLOWED → real IP"
                + ANSI_RESET);
        System.out.println("      nslookup -port=" + actualDnsPort + " wikipedia.org 127.0.0.1");
        System.out.println("      nslookup -port=" + actualDnsPort + " github.com 127.0.0.1");
        System.out.println();
        System.out.println(ANSI_BLUE
                + "  Press Ctrl+C to stop gracefully."
                + ANSI_RESET);
        System.out.println(ANSI_BLUE
                + "  ─────────────────────────────────────────────────────────────────"
                + ANSI_RESET);
        System.out.println();
    }
}
