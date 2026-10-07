package com.omnisink.parser;

import com.omnisink.model.DnsQuery;

import java.util.Locale;

/**
 * DnsParser — low-level RFC 1035 wire-format binary parser.
 *
 * <p>Parses the header and question section of a raw UDP DNS datagram into a
 * {@link DnsQuery} value object.  Only the question section is decoded; answer
 * and additional sections are intentionally ignored because OmniSink never
 * processes server-initiated responses.
 *
 * <p>This class is stateless and thread-safe; all methods are static.
 */
public final class DnsParser {

    /** RFC 1035 §4.1.1 — minimum valid DNS message is a 12-byte header. */
    private static final int DNS_HEADER_SIZE = 12;

    /** RFC 1035 label compression pointer mask. */
    private static final int COMPRESSION_POINTER_MASK = 0xC0;

    /** Private constructor — utility class, never instantiated. */
    private DnsParser() {}

    // ----------------------------------------------------------------- public API

    /**
     * Parses a raw DNS UDP datagram buffer into a {@link DnsQuery}.
     *
     * @param buffer the raw byte array received from the UDP socket
     * @param length the number of valid bytes in {@code buffer}
     * @return a fully populated {@link DnsQuery}
     * @throws IllegalArgumentException if the buffer is too short, the QDCOUNT
     *         is zero, or the QNAME encoding is malformed
     */
    public static DnsQuery parse(byte[] buffer, int length) throws IllegalArgumentException {
        // ---- 1. Minimum-size guard -------------------------------------------
        if (buffer == null || length < DNS_HEADER_SIZE) {
            throw new IllegalArgumentException(
                "DNS message too short: got " + length + " bytes, need at least " + DNS_HEADER_SIZE);
        }

        // ---- 2. Header decoding (RFC 1035 §4.1.1) ---------------------------
        int transactionId = ((buffer[0] & 0xFF) << 8) | (buffer[1] & 0xFF);
        int flags         = ((buffer[2] & 0xFF) << 8) | (buffer[3] & 0xFF);
        int qdCount       = ((buffer[4] & 0xFF) << 8) | (buffer[5] & 0xFF);

        if (qdCount < 1) {
            throw new IllegalArgumentException(
                "DNS message has QDCOUNT=" + qdCount + "; at least 1 question required");
        }

        // ---- 3. QNAME extraction (RFC 1035 §4.1.2) --------------------------
        // Question section starts immediately after the 12-byte header.
        int currentIndex = DNS_HEADER_SIZE;
        StringBuilder domainBuilder = new StringBuilder(64);

        try {
            while (currentIndex < length) {
                int labelLen = buffer[currentIndex] & 0xFF;

                // Detect RFC 1035 §4.1.4 compression pointer (top two bits set)
                if ((labelLen & COMPRESSION_POINTER_MASK) == COMPRESSION_POINTER_MASK) {
                    // Compression pointers are valid in *responses* but should
                    // not appear in queries. Treat as malformed to avoid loops.
                    throw new IllegalArgumentException(
                        "Unexpected compression pointer in DNS query QNAME at offset " + currentIndex);
                }

                // Null label — end of QNAME
                if (labelLen == 0) {
                    currentIndex++; // advance past the 0x00 terminator byte
                    break;
                }

                // Guard against reading past the end of the buffer
                if (currentIndex + labelLen >= length) {
                    throw new IllegalArgumentException(
                        "QNAME label overruns buffer: offset=" + currentIndex
                        + " labelLen=" + labelLen + " packetLen=" + length);
                }

                // Append dot separator between labels (but not before the first one)
                if (domainBuilder.length() > 0) {
                    domainBuilder.append('.');
                }

                // Decode label bytes as US-ASCII (DNS is ASCII at the wire level)
                currentIndex++; // advance past the length byte
                for (int i = 0; i < labelLen; i++) {
                    domainBuilder.append((char) (buffer[currentIndex + i] & 0xFF));
                }
                currentIndex += labelLen;
            }
        } catch (ArrayIndexOutOfBoundsException aioobe) {
            throw new IllegalArgumentException(
                "Buffer underrun while parsing QNAME: " + aioobe.getMessage(), aioobe);
        }

        // Normalise: lowercase, strip any trailing dot
        String rawDomain = domainBuilder.toString();
        if (rawDomain.endsWith(".")) {
            rawDomain = rawDomain.substring(0, rawDomain.length() - 1);
        }
        String domain = rawDomain.toLowerCase(Locale.ROOT);

        // ---- 4. QTYPE & QCLASS extraction -----------------------------------
        // currentIndex now points to the first byte of QTYPE (2 bytes) + QCLASS (2 bytes)
        if (currentIndex + 4 > length) {
            throw new IllegalArgumentException(
                "DNS message truncated before QTYPE/QCLASS at offset " + currentIndex);
        }

        int qType  = ((buffer[currentIndex]     & 0xFF) << 8) | (buffer[currentIndex + 1] & 0xFF);
        int qClass = ((buffer[currentIndex + 2] & 0xFF) << 8) | (buffer[currentIndex + 3] & 0xFF);

        // ---- 5. Raw question section extraction (offset 12 → end of QCLASS) -
        // This slice is mirrored verbatim into the response to comply with RFC 1035.
        int questionOffset = DNS_HEADER_SIZE;
        int questionEnd    = currentIndex + 4;          // exclusive end (past QCLASS)
        int questionLength = questionEnd - questionOffset;

        byte[] rawQuestionBytes = new byte[questionLength];
        System.arraycopy(buffer, questionOffset, rawQuestionBytes, 0, questionLength);

        // ---- 6. Assemble and return -----------------------------------------
        return new DnsQuery(
            transactionId,
            flags,
            domain,
            qType,
            qClass,
            rawQuestionBytes,
            questionOffset,
            questionLength
        );
    }
}
