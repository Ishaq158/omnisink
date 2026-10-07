package com.omnisink.engine;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * RuleManager — loads, parses, and hot-reloads domain blocklist/allowlist text
 * files from the {@code ./lists/} directory on the local filesystem.
 *
 * <p>Supported input formats:
 * <ul>
 *   <li>Plain domain: {@code example.com}
 *   <li>Hosts-file entries: {@code 0.0.0.0 example.com} or {@code 127.0.0.1 example.com}
 *   <li>Comment lines starting with {@code #}, {@code !}, or {@code //} are ignored.
 *   <li>Blank / whitespace-only lines are ignored.
 * </ul>
 *
 * <p>All domain strings are trimmed, lowercased, and de-duplicated.  The class
 * is not thread-safe by itself — callers should synchronise externally or call
 * {@link #reloadAll()} from a single management thread only.
 */
public final class RuleManager {

    private static final Logger LOG = Logger.getLogger(RuleManager.class.getName());

    /** Root directory that contains all list files. */
    private final File listsDir;

    // ---- Per-category domain sets (populated by loadAll / reloadAll) ---------
    private Set<String> allowlist     = new HashSet<>();
    private Set<String> customBlacklist = new HashSet<>();
    private Set<String> adsList       = new HashSet<>();
    private Set<String> phishingList  = new HashSet<>();
    private Set<String> adultList     = new HashSet<>();
    private Set<String> socialList    = new HashSet<>();

    // -------------------------------------------------------------- ctors

    /**
     * Constructs a {@code RuleManager} that reads lists from {@code ./lists/}.
     */
    public RuleManager() {
        this(new File("lists"));
    }

    /**
     * Constructs a {@code RuleManager} with an explicit lists directory.
     *
     * @param listsDir directory containing the list files
     */
    public RuleManager(File listsDir) {
        this.listsDir = listsDir;
    }

    // -------------------------------------------------------------- public API

    /**
     * Loads all domain lists from disk.  Equivalent to calling {@link #reloadAll()}.
     */
    public void loadAll() {
        reloadAll();
    }

    /**
     * Clears all in-memory sets and reloads every list file from disk.
     *
     * <p>If a file is missing, a warning is logged and an empty set is kept for
     * that category — the server continues running with reduced coverage.
     */
    public void reloadAll() {
        LOG.info("[RuleManager] Reloading all domain lists from: " + listsDir.getAbsolutePath());

        allowlist       = loadFile("allowlist.txt");
        customBlacklist = loadFile("blacklist.txt");
        adsList         = loadFile("ads.txt");
        phishingList    = loadFile("phishing.txt");
        adultList       = loadFile("adult.txt");
        socialList      = loadFile("social.txt");

        LOG.info(String.format(
            "[RuleManager] Loaded — allowlist:%d, blacklist:%d, ads:%d, phishing:%d, adult:%d, social:%d",
            allowlist.size(), customBlacklist.size(), adsList.size(),
            phishingList.size(), adultList.size(), socialList.size()));
    }

    // -------------------------------------------------------------- accessors

    /** Returns an unmodifiable view of the allowlist set. */
    public Set<String> getAllowlist()       { return Collections.unmodifiableSet(allowlist);       }

    /** Returns an unmodifiable view of the custom blacklist set. */
    public Set<String> getCustomBlacklist() { return Collections.unmodifiableSet(customBlacklist); }

    /** Returns an unmodifiable view of the ads/tracker list. */
    public Set<String> getAdsList()        { return Collections.unmodifiableSet(adsList);         }

    /** Returns an unmodifiable view of the phishing/threat list. */
    public Set<String> getPhishingList()   { return Collections.unmodifiableSet(phishingList);    }

    /** Returns an unmodifiable view of the adult content list. */
    public Set<String> getAdultList()      { return Collections.unmodifiableSet(adultList);       }

    /** Returns an unmodifiable view of the social-media/gaming list. */
    public Set<String> getSocialList()     { return Collections.unmodifiableSet(socialList);      }

    // -------------------------------------------------------------- file loading

    /**
     * Reads a single list file and returns a mutable {@link HashSet} of domain
     * strings, filtered and normalised.
     *
     * @param filename filename relative to {@link #listsDir}
     * @return a populated set (may be empty if the file is absent or blank)
     */
    private Set<String> loadFile(String filename) {
        File file = new File(listsDir, filename);
        Set<String> domains = new HashSet<>();

        if (!file.exists()) {
            LOG.warning("[RuleManager] List file not found (skipping): " + file.getAbsolutePath());
            return domains;
        }

        try (BufferedReader reader = new BufferedReader(new FileReader(file))) {
            String line;
            int lineNumber = 0;
            while ((line = reader.readLine()) != null) {
                lineNumber++;
                String domain = parseLine(line);
                if (domain != null && !domain.isEmpty()) {
                    domains.add(domain);
                }
            }
            LOG.fine("[RuleManager] " + filename + " → " + domains.size() + " domains loaded from " + lineNumber + " lines.");
        } catch (IOException e) {
            LOG.log(Level.WARNING, "[RuleManager] Failed to read list file: " + file.getAbsolutePath(), e);
        }

        return domains;
    }

    /**
     * Parses a single text line into a normalised domain string, or returns
     * {@code null} if the line should be ignored.
     *
     * <p>Handles:
     * <ul>
     *   <li>Comment lines: {@code # comment}, {@code ! comment}, {@code // comment}
     *   <li>Blank lines
     *   <li>Hosts-file lines: {@code 0.0.0.0 domain.com} or {@code 127.0.0.1 domain.com}
     *   <li>Plain domain lines: {@code domain.com}
     * </ul>
     */
    private static String parseLine(String line) {
        if (line == null) return null;

        // Strip inline comments first (anything after a '#' that is not the start of the line)
        // We handle the full-line comment check below.
        String trimmed = line.trim();

        // Skip empty lines
        if (trimmed.isEmpty()) return null;

        // Skip comment lines
        if (trimmed.startsWith("#")
                || trimmed.startsWith("!")
                || trimmed.startsWith("//")) {
            return null;
        }

        // Handle hosts-file format: "0.0.0.0 domain.com" or "127.0.0.1 domain.com"
        if (trimmed.startsWith("0.0.0.0 ")
                || trimmed.startsWith("0.0.0.0\t")
                || trimmed.startsWith("127.0.0.1 ")
                || trimmed.startsWith("127.0.0.1\t")) {
            String[] parts = trimmed.split("\\s+", 2);
            if (parts.length >= 2) {
                trimmed = parts[1].trim();
            }
        }

        // Strip any trailing inline comment
        int hashPos = trimmed.indexOf('#');
        if (hashPos > 0) {
            trimmed = trimmed.substring(0, hashPos).trim();
        }

        // Strip ports if any (e.g. "domain.com:80")
        int colonPos = trimmed.indexOf(':');
        if (colonPos > 0) {
            trimmed = trimmed.substring(0, colonPos).trim();
        }

        // Skip localhost / loopback entries that sneak in from hosts files
        if (trimmed.equals("localhost")
                || trimmed.equals("local")
                || trimmed.isEmpty()) {
            return null;
        }

        // Final normalisation: lowercase, strip any leading wildcard (*.domain.com → domain.com)
        trimmed = trimmed.toLowerCase(java.util.Locale.ROOT);
        if (trimmed.startsWith("*.")) {
            trimmed = trimmed.substring(2);
        }

        return trimmed.isEmpty() ? null : trimmed;
    }
}
