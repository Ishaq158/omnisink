package com.omnisink.model;

/**
 * RuleVerdict — Enumerated policy decisions returned by the PolicyEngine.
 * Each verdict carries a human-readable label and a UI accent colour (hex).
 */
public enum RuleVerdict {

    ALLOWED("Allowed", "#10B981"),
    BLOCKED_AD("Ad / Tracker", "#F59E0B"),
    BLOCKED_PHISHING("Phishing / Threat", "#EF4444"),
    BLOCKED_ADULT("NSFW Blocked", "#EC4899"),
    BLOCKED_STUDY("Study Mode", "#8B5CF6"),
    BLOCKED_CUSTOM("Custom Blacklist", "#6366F1"),
    BLOCKED_UPSTREAM("Upstream Threat Block", "#DC2626"),
    INVALID_DOMAIN("Invalid Domain", "#64748B");

    // ------------------------------------------------------------------ fields
    private final String label;
    private final String colorHex;

    // --------------------------------------------------------------- ctor
    RuleVerdict(String label, String colorHex) {
        this.label    = label;
        this.colorHex = colorHex;
    }

    // ---------------------------------------------------------------- accessors
    /** Human-readable label shown in the dashboard and console. */
    public String getLabel() {
        return label;
    }

    /** CSS-compatible hex colour string, e.g. {@code "#EF4444"}. */
    public String getColorHex() {
        return colorHex;
    }

    /**
     * Returns {@code true} for every non-ALLOWED verdict; the DNS server uses
     * this to decide whether to sinkhole or relay the query.
     */
    public boolean isBlocked() {
        return this != ALLOWED && this != INVALID_DOMAIN;
    }
}
