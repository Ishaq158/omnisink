package com.omnisink.engine;

import com.omnisink.model.RuleVerdict;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;

/**
 * PolicyEngine — the central domain evaluation hub.
 *
 * <p>Determines the {@link RuleVerdict} for incoming DNS questions by
 * walking a hierarchical rule chain:
 * <ol>
 *   <li><b>Allowlist</b> — explicit allows override all blocking rules
 *   <li><b>Custom Blacklist</b> — user-defined custom blocked domains
 *   <li><b>Phishing List</b> — threat and malware domains
 *   <li><b>Ads List</b> — advertising and telemetry trackers
 *   <li><b>Adult List</b> — adult and mature content domains
 *   <li><b>Study Mode</b> — social media and distraction domains (when active)
 *   <li><b>Default</b> — allowed (passed to upstream resolver)
 * </ol>
 *
 * <p>All state is thread-safe: toggles use {@link AtomicBoolean} and can be
 * flipped safely by the web API handler threads without requiring explicit
 * synchronisation. Domain sets use {@link ConcurrentHashMap}-backed sets for
 * the same reason.
 */
public final class PolicyEngine {

    private static final Logger LOG = Logger.getLogger(PolicyEngine.class.getName());

    // ---- Domain sets (concurrent for safe runtime mutation) ------------------
    private final Set<String> allowlist       = ConcurrentHashMap.newKeySet();
    private final Set<String> customBlacklist = ConcurrentHashMap.newKeySet();
    private final Set<String> adsList         = ConcurrentHashMap.newKeySet();
    private final Set<String> phishingList    = ConcurrentHashMap.newKeySet();
    private final Set<String> adultList       = ConcurrentHashMap.newKeySet();
    private final Set<String> socialList      = ConcurrentHashMap.newKeySet();

    // ---- Feature toggles (atomic for thread-safe read/write) ----------------
    private final AtomicBoolean blockAds      = new AtomicBoolean(true);
    private final AtomicBoolean blockPhishing = new AtomicBoolean(true);
    private final AtomicBoolean blockAdult    = new AtomicBoolean(true);
    private final AtomicBoolean studyMode     = new AtomicBoolean(false);

    /** When true, study-mode blocks regardless of the time window. */
    private final AtomicBoolean studyModeForced = new AtomicBoolean(true);

    /** Hour of the day (0-23) at which the study window begins. */
    private final AtomicInteger studyStartHour = new AtomicInteger(18); // 6 PM

    /** Hour of the day (0-23) at which the study window ends (exclusive). */
    private final AtomicInteger studyEndHour   = new AtomicInteger(21); // 9 PM

    // -------------------------------------------------------------- ctor

    /** Creates a policy engine with empty domain sets and default toggles. */
    public PolicyEngine() {}

    // -------------------------------------------------------------- population

    /**
     * Atomically replaces the contents of all internal domain sets with data
     * loaded by a {@link RuleManager}. Safe to call at runtime for hot-reload.
     *
     * @param rm the fully-loaded {@link RuleManager} instance
     */
    public void loadFromRuleManager(RuleManager rm) {
        replaceAll(allowlist,       rm.getAllowlist());
        replaceAll(customBlacklist, rm.getCustomBlacklist());
        replaceAll(adsList,         rm.getAdsList());
        replaceAll(phishingList,    rm.getPhishingList());
        replaceAll(adultList,       rm.getAdultList());
        replaceAll(socialList,      rm.getSocialList());

        LOG.info("[PolicyEngine] Domain sets populated from RuleManager.");
    }

    // -------------------------------------------------------------- evaluation

    /**
     * Evaluates {@code domain} against the policy chain and returns the
     * corresponding {@link RuleVerdict}.
     *
     * @param domain normalised, lowercase fully-qualified domain name
     * @return a non-null {@link RuleVerdict}
     */
    public RuleVerdict evaluate(String domain) {
        if (domain == null || domain.isEmpty()) {
            return RuleVerdict.ALLOWED;
        }

        // 1. Allowlist takes absolute precedence
        if (matches(allowlist, domain)) {
            return RuleVerdict.ALLOWED;
        }

        // 2. Custom user blacklist
        if (matches(customBlacklist, domain)) {
            return RuleVerdict.BLOCKED_CUSTOM;
        }

        // 3. Phishing / threat list
        if (blockPhishing.get() && matches(phishingList, domain)) {
            return RuleVerdict.BLOCKED_PHISHING;
        }

        // 4. Ads / tracker list
        if (blockAds.get() && matches(adsList, domain)) {
            return RuleVerdict.BLOCKED_AD;
        }

        // 5. Adult content list
        if (blockAdult.get() && matches(adultList, domain)) {
            return RuleVerdict.BLOCKED_ADULT;
        }

        // 6. Study mode — blocks social/gaming domains immediately when toggled on
        if (studyMode.get()) {
            if (matches(socialList, domain)) {
                return RuleVerdict.BLOCKED_STUDY;
            }
        }

        // 7. Default: allow
        return RuleVerdict.ALLOWED;
    }

    // -------------------------------------------------------------- runtime mutation

    /** Adds a domain to the custom blacklist at runtime. */
    public void addToBlacklist(String domain) {
        if (domain != null && !domain.isBlank()) {
            customBlacklist.add(domain.toLowerCase(java.util.Locale.ROOT).trim());
            LOG.info("[PolicyEngine] Added to blacklist: " + domain);
        }
    }

    /** Removes a domain from the custom blacklist. */
    public void removeFromBlacklist(String domain) {
        if (domain != null) {
            customBlacklist.remove(domain.toLowerCase(java.util.Locale.ROOT).trim());
        }
    }

    /** Adds a domain to the allowlist at runtime. */
    public void addToAllowlist(String domain) {
        if (domain != null && !domain.isBlank()) {
            allowlist.add(domain.toLowerCase(java.util.Locale.ROOT).trim());
            LOG.info("[PolicyEngine] Added to allowlist: " + domain);
        }
    }

    /** Removes a domain from the allowlist. */
    public void removeFromAllowlist(String domain) {
        if (domain != null) {
            allowlist.remove(domain.toLowerCase(java.util.Locale.ROOT).trim());
        }
    }

    // -------------------------------------------------------------- toggle setters

    public void setBlockAds(boolean value)      { blockAds.set(value);      }
    public void setBlockPhishing(boolean value) { blockPhishing.set(value); }
    public void setBlockAdult(boolean value)    { blockAdult.set(value);    }
    public void setStudyMode(boolean value)     { studyMode.set(value);     }
    public void setStudyModeForced(boolean v)   { studyModeForced.set(v);   }
    public void setStudyStartHour(int hour)     { studyStartHour.set(hour); }
    public void setStudyEndHour(int hour)       { studyEndHour.set(hour);   }

    // -------------------------------------------------------------- toggle getters

    public boolean isBlockAds()      { return blockAds.get();        }
    public boolean isBlockPhishing() { return blockPhishing.get();   }
    public boolean isBlockAdult()    { return blockAdult.get();      }
    public boolean isStudyMode()     { return studyMode.get();       }
    public boolean isStudyForced()   { return studyModeForced.get(); }
    public int     getStudyStart()   { return studyStartHour.get();  }
    public int     getStudyEnd()     { return studyEndHour.get();    }

    // ---- set size accessors (for API response) --------------------------------
    public int allowlistSize()       { return allowlist.size();       }
    public int blacklistSize()       { return customBlacklist.size(); }
    public int adsListSize()         { return adsList.size();         }
    public int phishingListSize()    { return phishingList.size();    }
    public int adultListSize()       { return adultList.size();       }
    public int socialListSize()      { return socialList.size();      }

    // -------------------------------------------------------------- private helpers

    /**
     * Hierarchical subdomain matching.
     * Checks the full domain first, then walks up the label tree.
     * A {@code true} match on any level causes an immediate return.
     *
     * @param set the domain set to check against
     * @param domain the normalised domain to look up
     * @return {@code true} if the domain or any parent label is in the set
     */
    private boolean matches(Set<String> set, String domain) {
        if (set.isEmpty()) {
            return false;
        }

        // Exact match first (most common case)
        if (set.contains(domain)) {
            return true;
        }

        // Walk up parent labels
        String current = domain;
        while (true) {
            int dotIndex = current.indexOf('.');
            if (dotIndex < 0) {
                break; // no more dots → reached the TLD
            }
            current = current.substring(dotIndex + 1);
            if (current.isEmpty()) {
                break;
            }
            if (set.contains(current)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Atomically replaces all entries in a concurrent set with contents of a source set.
     */
    private static void replaceAll(Set<String> target, Set<String> source) {
        target.clear();
        target.addAll(source);
    }
}
