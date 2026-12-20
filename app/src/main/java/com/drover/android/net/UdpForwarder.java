package com.drover.android.net;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Forwards UDP from the tunnel to the real network (UDP is never proxied, same as the Windows version)
 * and performs Drover's voice "UDP discovery" manipulation: before the first 74-byte Discord IP discovery
 * packet of a flow it sends the optional drover-packet.bin contents, then a 0x00 byte, then a 0x01 byte,
 * then waits 50 ms.
 *
 * In proxy mode, DNS queries (port 53) are sent as DNS-over-TCP through the proxy so that DNS
 * cannot be blocked or tampered with locally.
 */
public final class UdpForwarder {

    /** Supplies the extra packet to send before the built-in manipulation; may return null. */
    public interface DecoySource {
        byte[] load();
    }

    private static final long IDLE_TIMEOUT_MS = 120_000;
    private static final long DNS_IDLE_TIMEOUT_MS = 20_000;

    private final PacketSink sink;
    private final DecoySource decoy;
    private final Connector dnsConnector; // null = plain UDP DNS
    private final Map<FlowKey, Session> sessions = new ConcurrentHashMap<>();
    private final ConcurrentLinkedQueue<Session> toRegister = new ConcurrentLinkedQueue<>();
    private final ExecutorService dnsPool;
    private Selector selector;
    private Thread thread;
    private volatile boolean running;

    private static final class Session {
        final FlowKey key;
        final DatagramChannel ch;
        volatile long lastActive = System.currentTimeMillis();
        boolean discoveryDone;

        Session(FlowKey key, DatagramChannel ch) {
            this.key = key;
            this.ch = ch;
        }
    }

    public UdpForwarder(PacketSink sink, DecoySource decoy, Connector dnsConnector) {
        this.sink = sink;
        this.decoy = decoy;
        this.dnsConnector = dnsConnector;
        this.dnsPool = new ThreadPoolExecutor(0, 16, 30, TimeUnit.SECONDS, new LinkedBlockingQueue<Runnable>(512));
    }

    public void start() throws IOException {
        selector = Selector.open();
        running = true;
        thread = new Thread(new Runnable() {
            @Override
            public void run() {
                loop();
            }
        }, "drover-udp");
        thread.setDaemon(true);
        thread.start();
    }

    public void stop() {
        running = false;
        if (selector != null) selector.wakeup();
        for (Session s : sessions.values()) closeSession(s);
        sessions.clear();
        dnsPool.shutdownNow();
        if (thread != null) {
            try {
                thread.join(1000);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }
        try {
            if (selector != null) selector.close();
        } catch (IOException ignored) {
        }
    }

    /** Called from the TUN reader thread for every UDP packet. */
    public void handle(Packets.Ip p) {
        if (!running) return;
        if (dnsConnector != null && p.dstPort == 53) {
            final byte[] query = new byte[p.payloadLen];
            System.arraycopy(p.buf, p.payloadOff, query, 0, p.payloadLen);
            final byte[] src = p.src, dst = p.dst;
            final int srcPort = p.srcPort;
            try {
                dnsPool.execute(new Runnable() {
                    @Override
                    public void run() {
                        dnsOverTcp(src, srcPort, dst, query);
                    }
                });
            } catch (RuntimeException ignored) {
                // pool saturated or shutting down: drop, the resolver will retry
            }
            return;
        }

        FlowKey key = new FlowKey(p.src, p.srcPort, p.dst, p.dstPort);
        Session s = sessions.get(key);
        try {
            if (s == null) {
                DatagramChannel ch = DatagramChannel.open();
                ch.configureBlocking(false);
                ch.connect(new InetSocketAddress(InetAddress.getByAddress(p.dst), p.dstPort));
                s = new Session(key, ch);
                sessions.put(key, s);
                toRegister.add(s);
                selector.wakeup();
            }
            s.lastActive = System.currentTimeMillis();

            if (!s.discoveryDone && isDiscoveryPacket(p.buf, p.payloadOff, p.payloadLen)) {
                s.discoveryDone = true;
                doUdpDiscovery(s);
            }
            s.ch.write(ByteBuffer.wrap(p.buf, p.payloadOff, p.payloadLen));
        } catch (IOException e) {
            if (s != null) {
                sessions.remove(key);
                closeSession(s);
            }
        }
    }

    /** Discord's IP discovery request: 74 bytes, starting with type 0x0001 and length 0x0046. */
    static boolean isDiscoveryPacket(byte[] b, int off, int len) {
        return len == 74 && b[off] == 0x00 && b[off + 1] == 0x01 && b[off + 2] == 0x00 && b[off + 3] == 0x46;
    }

    private void doUdpDiscovery(Session s) throws IOException {
        byte[] extra = null;
        try {
            extra = decoy != null ? decoy.load() : null;
        } catch (RuntimeException ignored) {
        }
        if (extra != null && extra.length > 0) s.ch.write(ByteBuffer.wrap(extra));
        s.ch.write(ByteBuffer.wrap(new byte[]{0}));
        s.ch.write(ByteBuffer.wrap(new byte[]{1}));
        Log.d("UDP discovery manipulation sent" + (extra != null && extra.length > 0
                ? " (+" + extra.length + "-byte drover-packet.bin)" : ""));
        try {
            Thread.sleep(50);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void loop() {
        ByteBuffer rb = ByteBuffer.allocate(65535);
        long lastCleanup = System.currentTimeMillis();
        while (running) {
            try {
                selector.select(1000);
            } catch (IOException | RuntimeException e) {
                break;
            }
            Session reg;
            while ((reg = toRegister.poll()) != null) {
                try {
                    reg.ch.register(selector, SelectionKey.OP_READ, reg);
                } catch (ClosedChannelException | RuntimeException ignored) {
                }
            }
            Iterator<SelectionKey> it = selector.selectedKeys().iterator();
            while (it.hasNext()) {
                SelectionKey k = it.next();
                it.remove();
                Session s = (Session) k.attachment();
                if (!k.isValid() || !k.isReadable()) continue;
                try {
                    while (true) {
                        rb.clear();
                        int n = s.ch.read(rb);
                        if (n <= 0) break;
                        s.lastActive = System.currentTimeMillis();
                        sink.write(Packets.buildUdp(s.key.dst, s.key.dstPort, s.key.src, s.key.srcPort,
                                rb.array(), 0, n));
                    }
                } catch (PortUnreachableException ignored) {
                    // ICMP port unreachable; keep the flow, the app decides what to do
                } catch (IOException e) {
                    sessions.remove(s.key);
                    closeSession(s);
                }
            }
            long now = System.currentTimeMillis();
            if (now - lastCleanup > 5000) {
                lastCleanup = now;
                for (Session s : sessions.values()) {
                    long limit = s.key.dstPort == 53 ? DNS_IDLE_TIMEOUT_MS : IDLE_TIMEOUT_MS;
                    if (now - s.lastActive > limit) {
                        sessions.remove(s.key);
                        closeSession(s);
                    }
                }
            }
        }
    }

    private void dnsOverTcp(byte[] client, int clientPort, byte[] server, byte[] query) {
        if (query.length == 0 || query.length > 65535) return;
        Socket s = null;
        try {
            s = dnsConnector.connect(InetAddress.getByAddress(server).getHostAddress(), 53);
            s.setSoTimeout(8000);
            OutputStream out = s.getOutputStream();
            byte[] msg = new byte[query.length + 2];
            msg[0] = (byte) (query.length >> 8);
            msg[1] = (byte) query.length;
            System.arraycopy(query, 0, msg, 2, query.length);
            out.write(msg);
            out.flush();
            InputStream in = s.getInputStream();
            byte[] lb = ProxyConnector.readExact(in, 2);
            int len = ((lb[0] & 0xFF) << 8) | (lb[1] & 0xFF);
            byte[] resp = ProxyConnector.readExact(in, len);
            sink.write(Packets.buildUdp(server, 53, client, clientPort, resp, 0, resp.length));
        } catch (IOException e) {
            Log.d("DNS via proxy failed: " + e.getMessage());
        } finally {
            ProxyConnector.closeQuietly(s);
        }
    }

    private static void closeSession(Session s) {
        try {
            s.ch.close();
        } catch (IOException ignored) {
        }
    }
}
