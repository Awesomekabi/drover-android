package com.drover.android.net;

import java.io.IOException;

/** Ties the TCP and UDP handling together; the VPN service feeds it every packet read from the TUN device. */
public final class DroverEngine {

    private final TcpStack tcp;
    private final UdpForwarder udp;

    public DroverEngine(PacketSink sink, ProxyConfig proxy, UdpForwarder.DecoySource decoy, int mtu) {
        ProxyConnector connector = new ProxyConnector(proxy);
        this.tcp = new TcpStack(sink, connector, mtu);
        this.udp = new UdpForwarder(sink, decoy, proxy.isUsable() ? connector : null);
    }

    public void start() throws IOException {
        udp.start();
    }

    public void stop() {
        tcp.stop();
        udp.stop();
    }

    public void handlePacket(byte[] buf, int len) {
        Packets.Ip p = Packets.parse(buf, len);
        if (p == null) return;
        if (p.protocol == Packets.PROTO_TCP) tcp.handle(p);
        else if (p.protocol == Packets.PROTO_UDP) udp.handle(p);
    }
}
