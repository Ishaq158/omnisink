package com.omnisink.model;

/**
 * DnsQuery — immutable value object representing a successfully decoded
 * RFC 1035 DNS question section extracted from a raw UDP datagram.
 */
public final class DnsQuery {

    // ------------------------------------------------------------------ fields
    /** 16-bit message identifier copied from the client's header (bytes 0-1). */
    private final int transactionId;

    /** 16-bit header flags word (bytes 2-3). */
    private final int flags;

    /**
     * Normalised, fully-qualified domain name extracted from the QNAME field,
     * e.g. {@code "ads.doubleclick.net"}. Always lowercase, trailing dot stripped.
     */
    private final String domain;

    /** QTYPE field value (1 = A, 28 = AAAA, 15 = MX, etc.). */
    private final int queryType;

    /** QCLASS field value (1 = IN/Internet). */
    private final int queryClass;

    /**
     * Exact byte slice from the start of the question section (offset 12) through
     * the final QCLASS byte. Required to mirror the question back in the response
     * header without re-encoding.
     */
    private final byte[] rawQuestionBytes;

    /** Byte index at which the question section begins (always 12 for standard queries). */
    private final int questionOffset;

    /** Number of bytes in the question section (QNAME + QTYPE + QCLASS). */
    private final int questionLength;

    // --------------------------------------------------------------- ctor
    public DnsQuery(int transactionId,
                    int flags,
                    String domain,
                    int queryType,
                    int queryClass,
                    byte[] rawQuestionBytes,
                    int questionOffset,
                    int questionLength) {
        this.transactionId    = transactionId;
        this.flags            = flags;
        this.domain           = domain;
        this.queryType        = queryType;
        this.queryClass       = queryClass;
        // defensive copy so external mutation cannot corrupt internal state
        this.rawQuestionBytes = rawQuestionBytes.clone();
        this.questionOffset   = questionOffset;
        this.questionLength   = questionLength;
    }

    // ---------------------------------------------------------------- accessors
    public int getTransactionId()       { return transactionId;    }
    public int getFlags()               { return flags;            }
    public String getDomain()           { return domain;           }
    public int getQueryType()           { return queryType;        }
    public int getQueryClass()          { return queryClass;       }
    public byte[] getRawQuestionBytes() { return rawQuestionBytes.clone(); }
    public int getQuestionOffset()      { return questionOffset;   }
    public int getQuestionLength()      { return questionLength;   }

    @Override
    public String toString() {
        return "DnsQuery{txId=0x" + Integer.toHexString(transactionId)
             + ", domain='" + domain + "'"
             + ", type=" + queryType
             + ", class=" + queryClass + "}";
    }
}
