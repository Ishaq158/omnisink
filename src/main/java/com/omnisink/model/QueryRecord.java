package com.omnisink.model;

/**
 * QueryRecord — an audited DNS transaction stored in the telemetry ring-buffer.
 * Each record is emitted to the web dashboard via the {@code /api/stats} endpoint.
 */
public final class QueryRecord {

    // ------------------------------------------------------------------ fields
    /** Monotonically increasing sequence number assigned by StatsWebServer. */
    private final long id;

    /** Wall-clock time at which the query was received (epoch milliseconds). */
    private final long timestamp;

    /** Pre-formatted wall-clock time for display, e.g. {@code "11:42:01"}. */
    private final String formattedTime;

    /** Dotted-decimal IP address of the client that sent the DNS query. */
    private final String clientIp;

    /** Normalised domain name that was queried. */
    private final String domain;

    /** Policy decision made by the {@code PolicyEngine}. */
    private final RuleVerdict verdict;

    /** Total round-trip processing time in milliseconds. */
    private final long latencyMs;

    // --------------------------------------------------------------- ctor
    public QueryRecord(long id,
                       long timestamp,
                       String formattedTime,
                       String clientIp,
                       String domain,
                       RuleVerdict verdict,
                       long latencyMs) {
        this.id            = id;
        this.timestamp     = timestamp;
        this.formattedTime = formattedTime;
        this.clientIp      = clientIp;
        this.domain        = domain;
        this.verdict       = verdict;
        this.latencyMs     = latencyMs;
    }

    // ---------------------------------------------------------------- accessors
    public long getId()               { return id;            }
    public long getTimestamp()        { return timestamp;     }
    public String getFormattedTime()  { return formattedTime; }
    public String getClientIp()       { return clientIp;      }
    public String getDomain()         { return domain;        }
    public RuleVerdict getVerdict()   { return verdict;       }
    public long getLatencyMs()        { return latencyMs;     }

    // ------------------------------------------------------------------- JSON
    /**
     * Serialises this record to a JSON object string using hand-rolled string
     * concatenation — no external libraries required.
     *
     * @return a syntactically valid JSON object, e.g.
     *         {@code {"id":1,"time":"11:42","clientIp":"127.0.0.1",...}}
     */
    public String toJson() {
        // Escape any double-quotes or backslashes that might appear in domain names
        String safeDomain    = escapeJson(domain);
        String safeClientIp  = escapeJson(clientIp);
        String safeTime      = escapeJson(formattedTime);
        String safeLabel     = escapeJson(verdict.getLabel());
        String safeColor     = escapeJson(verdict.getColorHex());

        return "{"
             + "\"id\":"        + id                              + ","
             + "\"time\":\""    + safeTime                        + "\","
             + "\"clientIp\":\"" + safeClientIp                   + "\","
             + "\"domain\":\""  + safeDomain                      + "\","
             + "\"verdict\":\""  + safeLabel                      + "\","
             + "\"color\":\""   + safeColor                       + "\","
             + "\"blocked\":"   + verdict.isBlocked()             + ","
             + "\"latencyMs\":" + latencyMs
             + "}";
    }

    // ----------------------------------------------------------- private helpers
    /** Minimal JSON string escaper — handles {@code "} and {@code \}. */
    private static String escapeJson(String raw) {
        if (raw == null) return "";
        return raw.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    @Override
    public String toString() {
        return "QueryRecord{id=" + id + ", domain='" + domain + "', verdict=" + verdict + "}";
    }
}
