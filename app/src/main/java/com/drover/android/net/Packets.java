package com.drover.android.net;

import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

/** Minimal IPv4/IPv6 + TCP/UDP parsing and building for packets read from / written to the TUN device. */
public final class Packets {

    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;

    public static final int TCP_FIN = 0x01;
    public static final int TCP_SYN = 0x02;
    public static final int TCP_RST = 0x04;
    public static final int TCP_PSH = 0x08;
    public static final int TCP_ACK = 0x10;

    private static final AtomicInteger ipId = new AtomicInteger(1);

    /** A parsed IP packet. Fields reference the original buffer; copy what must be kept. */
    public static final class Ip {
        public byte[] buf;
        public int version;
        public int protocol;
        public byte[] src;
        public byte[] dst;
        public int l4Off;   // start of TCP/UDP header
        public int end;     // end of the IP packet within buf

        // UDP / TCP common
        public int srcPort;
        public int dstPort;
        public int payloadOff;
        public int payloadLen;

        // TCP only
        public int seq;
        public int ack;
        public int flags;
        public int window;
        public int mss; // from SYN options, 0 if absent
    }

    private Packets() {
    }

    /** Parses an IP packet; returns null when it is not a TCP/UDP packet we handle. */
    public static Ip parse(byte[] b, int len) {
        if (len < 20) return null;
        Ip p = new Ip();
        p.buf = b;
        p.version = (b[0] >> 4) & 0x0F;
        if (p.version == 4) {
            int ihl = (b[0] & 0x0F) * 4;
            int total = u16(b, 2);
            if (ihl < 20 || total < ihl || total > len) return null;
            int frag = u16(b, 6);
            if ((frag & 0x3FFF) != 0) return null; // fragments (MF set or offset != 0) are not supported
            p.protocol = b[9] & 0xFF;
            p.src = Arrays.copyOfRange(b, 12, 16);
            p.dst = Arrays.copyOfRange(b, 16, 20);
            p.l4Off = ihl;
            p.end = total;
        } else if (p.version == 6) {
            if (len < 40) return null;
            int payloadLen = u16(b, 4);
            if (40 + payloadLen > len) return null;
            p.protocol = b[6] & 0xFF; // extension headers are not supported
            p.src = Arrays.copyOfRange(b, 8, 24);
            p.dst = Arrays.copyOfRange(b, 24, 40);
            p.l4Off = 40;
            p.end = 40 + payloadLen;
        } else {
            return null;
        }

        int o = p.l4Off;
        if (p.protocol == PROTO_UDP) {
            if (p.end - o < 8) return null;
            p.srcPort = u16(b, o);
            p.dstPort = u16(b, o + 2);
            int udpLen = u16(b, o + 4);
            if (udpLen < 8 || o + udpLen > p.end) return null;
            p.payloadOff = o + 8;
            p.payloadLen = udpLen - 8;
            return p;
        } else if (p.protocol == PROTO_TCP) {
            if (p.end - o < 20) return null;
            p.srcPort = u16(b, o);
            p.dstPort = u16(b, o + 2);
            p.seq = s32(b, o + 4);
            p.ack = s32(b, o + 8);
            int dataOff = ((b[o + 12] >> 4) & 0x0F) * 4;
            if (dataOff < 20 || o + dataOff > p.end) return null;
            p.flags = b[o + 13] & 0x3F;
            p.window = u16(b, o + 14);
            if ((p.flags & TCP_SYN) != 0) p.mss = parseMss(b, o + 20, o + dataOff);
            p.payloadOff = o + dataOff;
            p.payloadLen = p.end - p.payloadOff;
            return p;
        }
        return null;
    }

    private static int parseMss(byte[] b, int from, int to) {
        int i = from;
        while (i < to) {
            int kind = b[i] & 0xFF;
            if (kind == 0) break;
            if (kind == 1) {
                i++;
                continue;
            }
            if (i + 1 >= to) break;
            int l = b[i + 1] & 0xFF;
            if (l < 2 || i + l > to) break;
            if (kind == 2 && l == 4) return u16(b, i + 2);
            i += l;
        }
        return 0;
    }

    public static byte[] buildUdp(byte[] src, int srcPort, byte[] dst, int dstPort,
                                  byte[] data, int off, int len) {
        int ipHdr = src.length == 4 ? 20 : 40;
        byte[] p = new byte[ipHdr + 8 + len];
        writeIpHeader(p, src, dst, PROTO_UDP, 8 + len);
        int o = ipHdr;
        put16(p, o, srcPort);
        put16(p, o + 2, dstPort);
        put16(p, o + 4, 8 + len);
        System.arraycopy(data, off, p, o + 8, len);
        int cs = l4Checksum(p, src, dst, PROTO_UDP, o, 8 + len);
        if (cs == 0) cs = 0xFFFF;
        put16(p, o + 6, cs);
        return p;
    }

    public static byte[] buildTcp(byte[] src, int srcPort, byte[] dst, int dstPort,
                                  int seq, int ack, int flags, int window, int mssOption,
                                  byte[] data, int off, int len) {
        int ipHdr = src.length == 4 ? 20 : 40;
        int tcpHdr = mssOption > 0 ? 24 : 20;
        byte[] p = new byte[ipHdr + tcpHdr + len];
        writeIpHeader(p, src, dst, PROTO_TCP, tcpHdr + len);
        int o = ipHdr;
        put16(p, o, srcPort);
        put16(p, o + 2, dstPort);
        put32(p, o + 4, seq);
        put32(p, o + 8, ack);
        p[o + 12] = (byte) ((tcpHdr / 4) << 4);
        p[o + 13] = (byte) flags;
        put16(p, o + 14, Math.max(0, Math.min(65535, window)));
        if (mssOption > 0) {
            p[o + 20] = 2;
            p[o + 21] = 4;
            put16(p, o + 22, mssOption);
        }
        if (len > 0) System.arraycopy(data, off, p, o + tcpHdr, len);
        put16(p, o + 16, l4Checksum(p, src, dst, PROTO_TCP, o, tcpHdr + len));
        return p;
    }

    private static void writeIpHeader(byte[] p, byte[] src, byte[] dst, int proto, int l4Len) {
        if (src.length == 4) {
            p[0] = 0x45;
            put16(p, 2, 20 + l4Len);
            put16(p, 4, ipId.getAndIncrement() & 0xFFFF);
            put16(p, 6, 0x4000); // don't fragment
            p[8] = 64;
            p[9] = (byte) proto;
            System.arraycopy(src, 0, p, 12, 4);
            System.arraycopy(dst, 0, p, 16, 4);
            put16(p, 10, finish(sum(p, 0, 20, 0)));
        } else {
            p[0] = 0x60;
            put16(p, 4, l4Len);
            p[6] = (byte) proto;
            p[7] = 64;
            System.arraycopy(src, 0, p, 8, 16);
            System.arraycopy(dst, 0, p, 24, 16);
        }
    }

    private static int l4Checksum(byte[] p, byte[] src, byte[] dst, int proto, int off, int len) {
        long s = 0;
        s = sum(src, 0, src.length, s);
        s = sum(dst, 0, dst.length, s);
        s += proto;
        s += len;
        s = sum(p, off, len, s);
        return finish(s);
    }

    private static long sum(byte[] b, int off, int len, long s) {
        int i = off;
        int end = off + len;
        while (i + 1 < end) {
            s += ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
            i += 2;
        }
        if (i < end) s += (b[i] & 0xFF) << 8;
        return s;
    }

    private static int finish(long s) {
        while ((s >> 16) != 0) s = (s & 0xFFFF) + (s >> 16);
        return (int) (~s & 0xFFFF);
    }

    public static int u16(byte[] b, int o) {
        return ((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF);
    }

    public static int s32(byte[] b, int o) {
        return ((b[o] & 0xFF) << 24) | ((b[o + 1] & 0xFF) << 16) | ((b[o + 2] & 0xFF) << 8) | (b[o + 3] & 0xFF);
    }

    static void put16(byte[] b, int o, int v) {
        b[o] = (byte) (v >> 8);
        b[o + 1] = (byte) v;
    }

    static void put32(byte[] b, int o, int v) {
        b[o] = (byte) (v >> 24);
        b[o + 1] = (byte) (v >> 16);
        b[o + 2] = (byte) (v >> 8);
        b[o + 3] = (byte) v;
    }
}
