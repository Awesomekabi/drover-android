package com.drover.android.net;

import java.util.Arrays;

/** Identifies one TCP/UDP flow coming from an app inside the tunnel. */
final class FlowKey {
    final byte[] src;
    final int srcPort;
    final byte[] dst;
    final int dstPort;
    private final int hash;

    FlowKey(byte[] src, int srcPort, byte[] dst, int dstPort) {
        this.src = src;
        this.srcPort = srcPort;
        this.dst = dst;
        this.dstPort = dstPort;
        this.hash = ((Arrays.hashCode(src) * 31 + srcPort) * 31 + Arrays.hashCode(dst)) * 31 + dstPort;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FlowKey)) return false;
        FlowKey k = (FlowKey) o;
        return srcPort == k.srcPort && dstPort == k.dstPort && Arrays.equals(src, k.src) && Arrays.equals(dst, k.dst);
    }

    @Override
    public int hashCode() {
        return hash;
    }
}
