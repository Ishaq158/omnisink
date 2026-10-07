package com.omnisink.web;

import java.util.List;
import java.util.Map;

/**
 * SimpleJson — a minimal, zero-dependency JSON serialisation utility.
 *
 * <p>Produces syntactically valid JSON from plain Java types:
 * {@code String}, {@code Number}, {@code Boolean}, {@code null},
 * {@link List}, and {@link Map}.
 *
 * <p>This class is intentionally kept simple: it does not support
 * deserialisation, pretty-printing, or streaming.  It exists solely to avoid
 * pulling in a JSON library (Jackson, Gson, etc.) while still emitting clean,
 * spec-compliant JSON for the REST API.
 *
 * <p>All methods are static; this class is never instantiated.
 */
public final class SimpleJson {

    /** Private ctor — utility class. */
    private SimpleJson() {}

    // -------------------------------------------------------------- public API

    /**
     * Serialises an arbitrary Java value to a JSON string fragment.
     *
     * <p>Supported types and their output:
     * <ul>
     *   <li>{@code null}      → {@code null}
     *   <li>{@link String}    → {@code "escaped string"}
     *   <li>{@link Number}    → numeric literal (no quotes)
     *   <li>{@link Boolean}   → {@code true} / {@code false}
     *   <li>{@link List}      → JSON array  {@code [elem, ...]}
     *   <li>{@link Map}       → JSON object {@code {"key":value, ...}}
     *   <li>anything else     → {@code toString()} wrapped in quotes
     * </ul>
     *
     * @param value the value to serialise
     * @return a JSON string fragment (never {@code null})
     */
    public static String toJson(Object value) {
        if (value == null) {
            return "null";
        }
        if (value instanceof String) {
            return quoteString((String) value);
        }
        if (value instanceof Number) {
            // Handle floating-point edge cases (NaN / Infinity are not valid JSON)
            if (value instanceof Double || value instanceof Float) {
                double d = ((Number) value).doubleValue();
                if (Double.isNaN(d) || Double.isInfinite(d)) {
                    return "null";
                }
                // Truncate trailing zeros for cleaner output: 21.600000 → 21.6
                String s = String.valueOf(d);
                if (s.endsWith(".0")) {
                    return s.substring(0, s.length() - 2);
                }
                return s;
            }
            return String.valueOf(value);
        }
        if (value instanceof Boolean) {
            return Boolean.TRUE.equals(value) ? "true" : "false";
        }
        if (value instanceof List<?>) {
            return arrayToJson((List<?>) value);
        }
        if (value instanceof Map<?, ?>) {
            return objectToJson((Map<?, ?>) value);
        }
        // Fallback: treat as opaque string
        return quoteString(value.toString());
    }

    /**
     * Convenience builder for a JSON object from key-value pairs.
     *
     * <p>Usage:
     * <pre>{@code
     * String json = SimpleJson.object(
     *     "status", "ok",
     *     "code",   200
     * );
     * // → {"status":"ok","code":200}
     * }</pre>
     *
     * @param keysAndValues alternating key (String) and value (Object) pairs
     * @return a JSON object string
     * @throws IllegalArgumentException if an odd number of arguments is supplied
     *         or if a key is not a {@link String}
     */
    public static String object(Object... keysAndValues) {
        if (keysAndValues.length % 2 != 0) {
            throw new IllegalArgumentException(
                "object() requires an even number of arguments (key-value pairs)");
        }
        StringBuilder sb = new StringBuilder("{");
        for (int i = 0; i < keysAndValues.length; i += 2) {
            if (i > 0) sb.append(',');
            Object keyObj = keysAndValues[i];
            if (!(keyObj instanceof String)) {
                throw new IllegalArgumentException("JSON object key must be a String, got: "
                    + (keyObj == null ? "null" : keyObj.getClass().getName()));
            }
            sb.append(quoteString((String) keyObj));
            sb.append(':');
            sb.append(toJson(keysAndValues[i + 1]));
        }
        sb.append('}');
        return sb.toString();
    }

    /**
     * Convenience builder for a JSON array from a varargs list of values.
     *
     * <p>Usage:
     * <pre>{@code
     * String json = SimpleJson.array("alpha", "beta", 42);
     * // → ["alpha","beta",42]
     * }</pre>
     *
     * @param values the elements to include in the array
     * @return a JSON array string
     */
    public static String array(Object... values) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < values.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(toJson(values[i]));
        }
        sb.append(']');
        return sb.toString();
    }

    // -------------------------------------------------------------- private helpers

    /**
     * Serialises a {@link List} to a JSON array string.
     * Elements are serialised recursively via {@link #toJson(Object)}.
     */
    private static String arrayToJson(List<?> list) {
        StringBuilder sb = new StringBuilder("[");
        boolean first = true;
        for (Object element : list) {
            if (!first) sb.append(',');
            first = false;
            sb.append(toJson(element));
        }
        sb.append(']');
        return sb.toString();
    }

    /**
     * Serialises a {@link Map} to a JSON object string.
     * Keys are converted to strings and quoted; values are serialised recursively.
     */
    private static String objectToJson(Map<?, ?> map) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (!first) sb.append(',');
            first = false;
            sb.append(quoteString(String.valueOf(entry.getKey())));
            sb.append(':');
            sb.append(toJson(entry.getValue()));
        }
        sb.append('}');
        return sb.toString();
    }

    /**
     * Wraps a string in double quotes and escapes characters that are illegal
     * inside a JSON string per RFC 8259 §7:
     * {@code "}, {@code \}, and control characters U+0000–U+001F.
     *
     * @param s the raw Java string (may be {@code null})
     * @return the JSON-encoded string including surrounding double quotes
     */
    public static String quoteString(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder(s.length() + 8);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b");  break;
                case '\f': sb.append("\\f");  break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                default:
                    if (c < 0x20) {
                        // Encode remaining control characters as unicode uXXXX escapes
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }
}
