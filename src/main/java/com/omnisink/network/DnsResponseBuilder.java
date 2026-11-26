package com.omnisink.network;

import com.omnisink.model.DnsQuery;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

/**
 * DnsResponseBuilder — synthesises a valid RFC 1035 DNS response datagram that
 * sinkholes the queried domain to {@code 0.0.0.0}.
 *
 * <p>
 * The generated response is structurally identical to what a real resolver
 * would return for an A query, except the RDATA is always {@code 0.0.0.0} and
 * the answer section is always exactly one RR. Clients that receive this
 * response will resolve the domain to the unroutable address and make no
 * outbound connection.
 *
 * <p>
 * This class is stateless; all methods are static.
 */
public final class DnsResponseBuilder {

    // ---- Well-known header flag words ----------------------------------------
    /**
     * Standard response flags:
     * <ul>
     * <li>QR = 1 (this is a Response)
     * <li>OPCODE = 0000 (Standard Query)
     * <li>AA = 0
     * <li>TC = 0
     * <li>RD = 1 (mirror: Recursion Desired was set in the query)
     * <li>RA = 1 (Recursion Available — we pretend we support it)
     * <li>Z = 000
     * <li>RCODE = 0000 (No Error)
     * </ul>
     * Binary: 1000 0001 1000 0000 = 0x8180
     */
    private static final byte FLAGS_HI = (byte) 0x81;
    private static final byte FLAGS_LO = (byte) 0x80;

    /** TTL = 60 seconds, encoded as a big-endian 32-bit integer. */
    private static final byte[] TTL_BYTES = { 0x00, 0x00, 0x00, 0x3C };

    /**
     * RFC 1035 §4.1.4 — compression pointer to offset 12 (0x000C), encoded as
     * 0xC00C (top two bits set = pointer, lower 14 bits = 12).
     */
    private static final byte[] NAME_POINTER = { (byte) 0xC0, 0x0C };

    /** Type A — IPv4 host address (0x0001). */
    private static final byte[] TYPE_A = { 0x00, 0x01 };
    /** Type AAAA — IPv6 host address (0x001C = 28). */
    private static final byte[] TYPE_AAAA = { 0x00, 0x1C };
    /** Type PTR — domain name pointer (0x000C = 12). */
    private static final byte[] TYPE_PTR = { 0x00, 0x0C };

    /** Class IN — Internet (0x0001). */
    private static final byte[] CLASS_IN = { 0x00, 0x01 };

    /** RDLENGTH for an IPv4 address = 4 bytes. */
    private static final byte[] RDLENGTH_A = { 0x00, 0x04 };
    /** RDLENGTH for an IPv6 address = 16 bytes. */
    private static final byte[] RDLENGTH_AAAA = { 0x00, 0x10 };

    /** The sinkhole IPv4 address 0.0.0.0. */
    private static final byte[] RDATA_ZERO_IPV4 = { 0x00, 0x00, 0x00, 0x00 };
    /** The sinkhole IPv6 address :: (16 zero bytes). */
    private static final byte[] RDATA_ZERO_IPV6 = new byte[16];

    /** QDCOUNT = 1 */
    private static final byte[] COUNT_ONE = { 0x00, 0x01 };
    /** Count = 0 */
    private static final byte[] COUNT_ZERO = { 0x00, 0x00 };

    /** Private constructor — utility class. */
    private DnsResponseBuilder() {
    }

    // -------------------------------------------------------------- public API

    /**
     * Builds a complete DNS sinkhole response for the supplied query.
     *
     * <p>
     * Synthesises an A (0.0.0.0) response for IPv4 A queries, an AAAA (::)
     * response for IPv6 AAAA queries, and a NODATA response for other types.
     *
     * @param query          the decoded question (must not be {@code null})
     * @param originalPacket the raw bytes of the client's request datagram
     * @return a byte array containing the complete RFC 1035 response message
     */
    public static byte[] buildSinkholeResponse(DnsQuery query, byte[] originalPacket) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(64);

        // ---- 1. DNS Header (12 bytes) ----------------------------------------
        // [0-1] Transaction ID — mirror from client request
        out.write((query.getTransactionId() >> 8) & 0xFF);
        out.write(query.getTransactionId() & 0xFF);

        // [2-3] Flags — standard response, no error
        out.write(FLAGS_HI);
        out.write(FLAGS_LO);

        // [4-5] QDCOUNT = 1
        writeBytes(out, COUNT_ONE);

        boolean isA = query.getQueryType() == 1;
        boolean isAaaa = query.getQueryType() == 28;
        boolean hasAnswer = isA || isAaaa;

        // [6-7] ANCOUNT = 1 (if A or AAAA) or 0 (NODATA)
        writeBytes(out, hasAnswer ? COUNT_ONE : COUNT_ZERO);

        // [8-9] NSCOUNT = 0
        writeBytes(out, COUNT_ZERO);

        // [10-11] ARCOUNT = 0
        writeBytes(out, COUNT_ZERO);

        // ---- 2. Question Section (verbatim copy from parsed query) -----------
        writeBytes(out, query.getRawQuestionBytes());

        // ---- 3. Answer Resource Record ---------------------------------------
        if (isA) {
            writeBytes(out, NAME_POINTER);
            writeBytes(out, TYPE_A);
            writeBytes(out, CLASS_IN);
            writeBytes(out, TTL_BYTES);
            writeBytes(out, RDLENGTH_A);
            writeBytes(out, RDATA_ZERO_IPV4);
        } else if (isAaaa) {
            writeBytes(out, NAME_POINTER);
            writeBytes(out, TYPE_AAAA);
            writeBytes(out, CLASS_IN);
            writeBytes(out, TTL_BYTES);
            writeBytes(out, RDLENGTH_AAAA);
            writeBytes(out, RDATA_ZERO_IPV6);
        }

        return out.toByteArray();
    }

    /**
     * Builds a PTR response for local loopback (1.0.0.127.in-addr.arpa)
     * pointing to "omnisink.local" for server identification by tools like
     * nslookup.
     */
    public static byte[] buildLocalPtrResponse(DnsQuery query) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(64);

        out.write((query.getTransactionId() >> 8) & 0xFF);
        out.write(query.getTransactionId() & 0xFF);
        out.write(FLAGS_HI);
        out.write(FLAGS_LO);
        writeBytes(out, COUNT_ONE);
        writeBytes(out, COUNT_ONE);
        writeBytes(out, COUNT_ZERO);
        writeBytes(out, COUNT_ZERO);

        // Question
        writeBytes(out, query.getRawQuestionBytes());

        // Answer
        writeBytes(out, NAME_POINTER);
        writeBytes(out, TYPE_PTR);
        writeBytes(out, CLASS_IN);
        writeBytes(out, TTL_BYTES);

        // RDATA: "omnisink.local" wire format: [8]omnisink[5]local[0]
        byte[] ptrName = {
                0x08, 'o', 'm', 'n', 'i', 's', 'i', 'n', 'k',
                0x05, 'l', 'o', 'c', 'a', 'l',
                0x00
        };
        out.write((ptrName.length >> 8) & 0xFF);
        out.write(ptrName.length & 0xFF);
        writeBytes(out, ptrName);

        return out.toByteArray();
    }

    /**
     * Builds an NXDOMAIN (RCODE=3, Name Error) response for the supplied query.
     * Returned for single-label domain names that contain no dot.
     *
     * <p>
     * Flags: QR=1, RD=1, RA=1, RCODE=3 (NXDOMAIN) → 0x8183
     *
     * @param query the decoded question section
     * @return a byte array containing the complete RFC 1035 NXDOMAIN response
     *         message
     */
    public static byte[] buildNxdomainResponse(DnsQuery query) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(64);

        // Transaction ID
        out.write((query.getTransactionId() >> 8) & 0xFF);
        out.write(query.getTransactionId() & 0xFF);

        // Flags: QR=1, RD=1, RA=1, RCODE=3 (NXDOMAIN) → 0x8183
        out.write(FLAGS_HI);
        out.write((byte) 0x83);

        // QDCOUNT = 1
        writeBytes(out, COUNT_ONE);

        // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        writeBytes(out, COUNT_ZERO);
        writeBytes(out, COUNT_ZERO);
        writeBytes(out, COUNT_ZERO);

        // Question section (mirrored verbatim)
        writeBytes(out, query.getRawQuestionBytes());

        return out.toByteArray();
    }

    /**
     * Builds a SERVFAIL response for the supplied transaction ID.
     *
     * <p>
     * SERVFAIL (RCODE=2) tells the client that the server encountered an
     * internal error. We return this when both upstream resolvers are
     * unreachable, rather than leaving the client to time-out.
     *
     * <p>
     * Flags: QR=1, OPCODE=0, AA=0, TC=0, RD=1, RA=1, Z=0, RCODE=2 → 0x8182
     *
     * @param transactionId the 16-bit ID mirrored from the original query
     * @return a minimal 12-byte SERVFAIL response
     */
    public static byte[] buildServfailResponse(int transactionId) {
        byte[] response = new byte[12];

        // Transaction ID
        response[0] = (byte) ((transactionId >> 8) & 0xFF);
        response[1] = (byte) (transactionId & 0xFF);

        // Flags: QR=1, RA=1, RCODE=2 (SERVFAIL) → 0x8182
        response[2] = (byte) 0x81;
        response[3] = (byte) 0x82;

        // QDCOUNT = ANCOUNT = NSCOUNT = ARCOUNT = 0
        // (bytes 4-11 remain 0x00 from zero-initialisation)

        return response;
    }

    // ---------------------------------------------------- private helpers

    /**
     * Writes all bytes in {@code src} to {@code out}, ignoring the checked
     * IOException.
     */
    private static void writeBytes(ByteArrayOutputStream out, byte[] src) {
        try {
            out.write(src);
        } catch (IOException e) {
            // ByteArrayOutputStream.write() never throws IOException in practice;
            // this catch exists only to satisfy the compiler.
            throw new RuntimeException("Unexpected I/O error writing to byte buffer", e);
        }
    }
}
