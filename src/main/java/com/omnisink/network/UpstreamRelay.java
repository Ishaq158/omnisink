package com.omnisink.network;

import java.io.IOException;
import java.net.*;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * UpstreamRelay — transparent DNS forwarder for queries that pass policy checks.
 *
 * <p>Sends the client's original query datagram to a primary upstream resolver
 * (Cloudflare {@code 1.1.1.1:53}). If the primary times out, retries once with
 * a secondary resolver (Google {@code 8.8.8.8:53}).  If both fail, returns a
 * SERVFAIL response byte array rather than leaving the client hanging.
 *
 * <p>Each forwarding operation opens its own short-lived {@link DatagramSocket}.
 * This keeps the implementation simple and avoids shared-socket concurrency
 * issues at the cost of a small per-query socket allocation overhead — acceptable
 * for a security gateway use case.
 */
public final class UpstreamRelay {

    private static final Logger LOG = Logger.getLogger(UpstreamRelay.class.getName());

    // ---- Upstream resolver addresses ----------------------------------------
    private static final String DEFAULT_PRIMARY   = "1.1.1.3";
    private static final int    DNS_PORT          = 53;
    private static final String DEFAULT_SECONDARY = "1.0.0.3";

    /** UDP socket read timeout in milliseconds before trying the secondary. */
    private static final int SOCKET_TIMEOUT_MS = 2_000;

    /** Maximum DNS UDP response payload size (RFC 1035 §2.3.4 original limit). */
    private static final int RESPONSE_BUFFER_SIZE = 1024;

    // ---- Configured upstream IPs (settable via constructor) ------------------
    private final String primaryIp;
    private final String secondaryIp;

    // -------------------------------------------------------------- ctors

    /** Constructs a relay using the default Cloudflare + Google upstream pair. */
    public UpstreamRelay() {
        this(DEFAULT_PRIMARY, DEFAULT_SECONDARY);
    }

    /**
     * Constructs a relay with explicit upstream resolver addresses.
     *
     * @param primaryIp   dotted-decimal IP of the primary resolver
     * @param secondaryIp dotted-decimal IP of the fallback resolver
     */
    public UpstreamRelay(String primaryIp, String secondaryIp) {
        this.primaryIp   = primaryIp;
        this.secondaryIp = secondaryIp;
    }

    // -------------------------------------------------------------- public API

    /**
     * Forwards a raw DNS query to an upstream resolver and returns the raw
     * response payload.
     *
     * @param queryBytes the original UDP datagram payload (must not be {@code null})
     * @param length     the number of valid bytes in {@code queryBytes}
     * @return the raw upstream response byte array, or a SERVFAIL packet if both
     *         resolvers are unreachable
     */
    public byte[] forward(byte[] queryBytes, int length) {
        // Try primary first, then secondary on failure
        byte[] response = tryRelay(queryBytes, length, primaryIp, DNS_PORT);
        if (response != null) {
            return response;
        }

        LOG.warning("[UpstreamRelay] Primary resolver " + primaryIp + " timed out. Retrying with " + secondaryIp);
        response = tryRelay(queryBytes, length, secondaryIp, DNS_PORT);
        if (response != null) {
            return response;
        }

        LOG.severe("[UpstreamRelay] Both upstream resolvers are unreachable. Returning SERVFAIL.");
        // Extract transactionId from queryBytes (bytes 0-1) for the SERVFAIL header
        int txId = (length >= 2) ? (((queryBytes[0] & 0xFF) << 8) | (queryBytes[1] & 0xFF)) : 0;
        return DnsResponseBuilder.buildServfailResponse(txId);
    }

    // -------------------------------------------------------------- private helpers

    /**
     * Attempts a single UDP relay to the given resolver.
     *
     * @return the response payload, or {@code null} if the attempt timed out or
     *         encountered a network error
     */
    private byte[] tryRelay(byte[] queryBytes, int length, String resolverIp, int resolverPort) {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(SOCKET_TIMEOUT_MS);

            InetAddress resolverAddress = InetAddress.getByName(resolverIp);

            // Send the original query datagram to the upstream resolver
            DatagramPacket sendPacket = new DatagramPacket(
                queryBytes, length, resolverAddress, resolverPort);
            socket.send(sendPacket);

            // Wait for the resolver's response
            byte[] responseBuffer = new byte[RESPONSE_BUFFER_SIZE];
            DatagramPacket receivePacket = new DatagramPacket(responseBuffer, responseBuffer.length);
            socket.receive(receivePacket);

            // Trim the buffer to the actual response length
            int responseLength = receivePacket.getLength();
            byte[] responseData = new byte[responseLength];
            System.arraycopy(responseBuffer, 0, responseData, 0, responseLength);
            return responseData;

        } catch (SocketTimeoutException e) {
            LOG.fine("[UpstreamRelay] Timeout waiting for response from " + resolverIp);
            return null;
        } catch (IOException e) {
            LOG.log(Level.WARNING, "[UpstreamRelay] I/O error communicating with " + resolverIp + ": " + e.getMessage(), e);
            return null;
        }
    }

    // ---------------------------------------------------------------- accessors

    public String getPrimaryIp()   { return primaryIp;   }
    public String getSecondaryIp() { return secondaryIp; }
}
