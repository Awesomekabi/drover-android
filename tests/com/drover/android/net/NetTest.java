package com.drover.android.net;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/** PC-side tests for the networking core: drives the TCP stack / UDP forwarder with synthetic IP packets. */
public class NetTest {

    static int failures = 0;

    static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    static final byte[] CLIENT = {10, 111, (byte) 222, 1};
    static final byte[] LOOP = {127, 0, 0, 1};

    // --------------------------------------------------------------------------------------------------
    public static void main(String[] a) throws Exception {
        testProxyConfig();
        int echoPort = startEchoServer();
        int socksPort = startSocks5(true);
        int httpPort = startHttpProxy(true);

        tcpTransfer("direct", new ProxyConnector(ProxyConfig.NONE), echoPort, 300_000);
        tcpTransfer("socks5+auth", new ProxyConnector(ProxyConfig.parse("socks5://user:p%ss@127.0.0.1:" + socksPort)), echoPort, 200_000);
        tcpTransfer("http+auth", new ProxyConnector(ProxyConfig.parse("http://user:p%ss@127.0.0.1:" + httpPort)), echoPort, 200_000);
        tcpRefused();
        testUdp();
        testBridge(socksPort, echoPort);
        testDnsOverProxy(socksPort);
        System.out.println(failures == 0 ? "ALL TESTS PASSED" : failures + " FAILURE(S)");
        System.exit(failures == 0 ? 0 : 1);
    }

    static void testProxyConfig() {
        ProxyConfig p = ProxyConfig.parse("http://127.0.0.1:1080");
        check(p.isHttp() && p.host.equals("127.0.0.1") && p.port == 1080 && !p.isAuth(), "parse http");
        p = ProxyConfig.parse("socks5://bob:s3cr:et@proxy.example.com:9050/");
        check(p.isSocks5() && p.login.equals("bob") && p.password.equals("s3cr:et") && p.host.equals("proxy.example.com") && p.port == 9050, "parse socks5 auth");
        p = ProxyConfig.parse("1.2.3.4:8080");
        check(p.isHttp() && p.port == 8080, "parse bare host:port = http");
        p = ProxyConfig.parse("https://h:1");
        check(p.isHttp(), "https -> http");
        check(!ProxyConfig.parse("").specified && !ProxyConfig.parse("nonsense").specified, "reject empty/invalid");
        check(!ProxyConfig.parse("ftp://h:1").isUsable(), "unsupported protocol not usable");
    }

    // ---- simulated TCP client ------------------------------------------------------------------------

    static class Collector implements PacketSink {
        final BlockingQueue<byte[]> q = new LinkedBlockingQueue<>();
        volatile int badChecksums = 0;

        public void write(byte[] p) {
            if (!checksumsOk(p)) badChecksums++;
            q.add(p);
        }

        Packets.Ip next(long ms) throws InterruptedException {
            byte[] b = q.poll(ms, TimeUnit.MILLISECONDS);
            return b == null ? null : Packets.parse(b, b.length);
        }
    }

    static byte[] tcp(int sport, byte[] dst, int dport, int seq, int ack, int flags, int win, int mss, byte[] d, int off, int len) {
        return Packets.buildTcp(CLIENT, sport, dst, dport, seq, ack, flags, win, mss, d, off, len);
    }

    static void feed(TcpStack st, byte[] pkt) {
        st.handle(Packets.parse(pkt, pkt.length));
    }

    static void tcpTransfer(String name, Connector conn, int echoPort, int size) throws Exception {
        Collector sink = new Collector();
        TcpStack st = new TcpStack(sink, conn, 1500);
        int sport = 40000 + new Random().nextInt(20000);
        int iss = 1000;
        feed(st, tcp(sport, LOOP, echoPort, iss, 0, Packets.TCP_SYN, 65535, 1460, null, 0, 0));
        Packets.Ip synack = sink.next(5000);
        check(synack != null && (synack.flags & (Packets.TCP_SYN | Packets.TCP_ACK)) == (Packets.TCP_SYN | Packets.TCP_ACK)
                && synack.ack == iss + 1 && synack.mss == 1460, name + ": SYN-ACK");
        if (synack == null) return;
        int sseq = synack.seq + 1;
        int cseq = iss + 1;
        feed(st, tcp(sport, LOOP, echoPort, cseq, sseq, Packets.TCP_ACK, 65535, 0, null, 0, 0));

        byte[] data = new byte[size];
        new Random(7).nextBytes(data);
        ByteArrayOutputStream got = new ByteArrayOutputStream();
        int sent = 0, acked = 0, peerWin = synack.window;
        int rcvNxt = sseq;
        boolean finSent = false, peerFin = false;
        long deadline = System.currentTimeMillis() + 30000;
        int dupData = 0;
        while (System.currentTimeMillis() < deadline) {
            // send what the window allows
            while (sent < size && sent - acked < peerWin) {
                int n = Math.min(1460, Math.min(size - sent, peerWin - (sent - acked)));
                feed(st, tcp(sport, LOOP, echoPort, cseq + sent, rcvNxt, Packets.TCP_ACK | Packets.TCP_PSH, 65535, 0, data, sent, n));
                sent += n;
            }
            if (sent == size && acked == size && !finSent && got.size() == size) {
                feed(st, tcp(sport, LOOP, echoPort, cseq + size, rcvNxt, Packets.TCP_ACK | Packets.TCP_FIN, 65535, 0, null, 0, 0));
                finSent = true;
            }
            Packets.Ip p = sink.next(200);
            if (p == null) {
                if (peerFin && finSent) break;
                continue;
            }
            if ((p.flags & Packets.TCP_RST) != 0) {
                check(false, name + ": unexpected RST");
                break;
            }
            if ((p.flags & Packets.TCP_ACK) != 0) {
                int ackOff = p.ack - cseq;
                if (ackOff > size) ackOff = size; // FIN
                if (ackOff > acked) acked = ackOff;
                peerWin = p.window;
            }
            if (p.payloadLen > 0) {
                if (p.seq == rcvNxt) {
                    got.write(p.buf, p.payloadOff, p.payloadLen);
                    rcvNxt += p.payloadLen;
                } else dupData++;
            }
            if ((p.flags & Packets.TCP_FIN) != 0 && p.seq + p.payloadLen == rcvNxt) {
                rcvNxt += 1;
                peerFin = true;
            }
            if (p.payloadLen > 0 || (p.flags & Packets.TCP_FIN) != 0) {
                feed(st, tcp(sport, LOOP, echoPort, cseq + sent + (finSent ? 1 : 0), rcvNxt, Packets.TCP_ACK, 65535, 0, null, 0, 0));
            }
            if (peerFin && finSent && st.sessionCount() == 0) break;
        }
        check(Arrays.equals(got.toByteArray(), data), name + ": " + size + " bytes echoed intact (got " + got.size() + ")");
        Thread.sleep(300);
        check(peerFin && st.sessionCount() == 0, name + ": clean FIN close, sessions=" + st.sessionCount());
        check(sink.badChecksums == 0, name + ": all checksums valid");
        st.stop();
    }

    static void tcpRefused() throws Exception {
        Collector sink = new Collector();
        TcpStack st = new TcpStack(sink, new ProxyConnector(ProxyConfig.NONE), 1500);
        ServerSocket ss = new ServerSocket(0);
        int port = ss.getLocalPort();
        ss.close();
        feed(st, tcp(45555, LOOP, port, 5, 0, Packets.TCP_SYN, 65535, 1460, null, 0, 0));
        Packets.Ip p = sink.next(5000);
        check(p != null && (p.flags & Packets.TCP_RST) != 0 && p.ack == 6, "refused connection -> RST to app");
        st.stop();
    }

    // ---- UDP -----------------------------------------------------------------------------------------

    static void testUdp() throws Exception {
        DatagramSocket server = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"));
        server.setSoTimeout(3000);
        Collector sink = new Collector();
        byte[] decoy = new byte[1200];
        decoy[0] = (byte) 0xC3;
        UdpForwarder f = new UdpForwarder(sink, () -> decoy, null);
        f.start();

        byte[] disc = new byte[74];
        disc[1] = 1;
        disc[3] = 0x46;
        byte[] pkt = Packets.buildUdp(CLIENT, 50000, LOOP, server.getLocalPort(), disc, 0, disc.length);
        long t0 = System.nanoTime();
        f.handle(Packets.parse(pkt, pkt.length));
        long ms = (System.nanoTime() - t0) / 1_000_000;

        List<Integer> sizes = new ArrayList<>();
        List<Integer> firstBytes = new ArrayList<>();
        DatagramPacket dp = new DatagramPacket(new byte[2000], 2000);
        SocketAddress clientAddr = null;
        for (int i = 0; i < 4; i++) {
            server.receive(dp);
            sizes.add(dp.getLength());
            firstBytes.add(dp.getData()[0] & 0xFF);
            clientAddr = dp.getSocketAddress();
        }
        check(sizes.equals(Arrays.asList(1200, 1, 1, 74)) && firstBytes.subList(0, 3).equals(Arrays.asList(0xC3, 0, 1)),
                "UDP discovery: decoy, 0x00, 0x01, then real packet " + sizes);
        check(ms >= 45, "UDP discovery waits ~50 ms (" + ms + " ms)");

        // second discovery-looking packet on the same flow: no extra packets
        f.handle(Packets.parse(pkt, pkt.length));
        server.receive(dp);
        check(dp.getLength() == 74, "manipulation only once per flow");

        byte[] reply = "hello-voice".getBytes(StandardCharsets.US_ASCII);
        server.send(new DatagramPacket(reply, reply.length, clientAddr));
        Packets.Ip r = sink.next(3000);
        check(r != null && r.protocol == Packets.PROTO_UDP && r.dstPort == 50000 && r.srcPort == server.getLocalPort()
                && Arrays.equals(r.dst, CLIENT)
                && new String(r.buf, r.payloadOff, r.payloadLen, StandardCharsets.US_ASCII).equals("hello-voice"),
                "UDP reply delivered back to the app");
        check(sink.badChecksums == 0, "UDP checksums valid");

        // non-discovery 74-byte packet on a new flow: untouched
        byte[] other = new byte[74];
        byte[] pkt2 = Packets.buildUdp(CLIENT, 50001, LOOP, server.getLocalPort(), other, 0, other.length);
        f.handle(Packets.parse(pkt2, pkt2.length));
        server.receive(dp);
        check(dp.getLength() == 74, "other UDP traffic is not modified");
        f.stop();
        server.close();
    }

    // ---- local HTTP proxy bridge -----------------------------------------------------------------------

    static void testBridge(int socksPort, int echoPort) throws Exception {
        LocalProxyBridge br = new LocalProxyBridge(new ProxyConnector(ProxyConfig.parse("socks5://user:p%ss@127.0.0.1:" + socksPort)));
        int port = br.start();
        try (Socket s = new Socket("127.0.0.1", port)) {
            s.setSoTimeout(5000);
            OutputStream o = s.getOutputStream();
            o.write(("CONNECT localhost:" + echoPort + " HTTP/1.1\r\nHost: localhost:" + echoPort + "\r\n\r\n").getBytes());
            String head = ProxyConnector.readHttpHead(s.getInputStream());
            o.write("ping-through-bridge".getBytes());
            byte[] b = ProxyConnector.readExact(s.getInputStream(), 19);
            check(head.startsWith("HTTP/1.1 200") && new String(b).equals("ping-through-bridge"),
                    "bridge CONNECT by host name via SOCKS5 upstream");
        }
        int webPort = startTinyWeb();
        try (Socket s = new Socket("127.0.0.1", port)) {
            s.setSoTimeout(5000);
            s.getOutputStream().write(("GET http://localhost:" + webPort + "/hi?x=1 HTTP/1.1\r\nHost: localhost\r\nProxy-Connection: keep-alive\r\n\r\n").getBytes());
            String resp = new String(s.getInputStream().readAllBytes());
            check(resp.contains("path=/hi?x=1") && !resp.contains("Proxy-Connection"), "bridge plain HTTP request rewritten to origin form");
        }
        try (Socket s = new Socket("127.0.0.1", port)) {
            s.setSoTimeout(5000);
            s.getOutputStream().write("CONNECT 127.0.0.1:1 HTTP/1.1\r\n\r\n".getBytes());
            String head = ProxyConnector.readHttpHead(s.getInputStream());
            check(head.startsWith("HTTP/1.1 502"), "bridge reports 502 when upstream fails");
        }
        br.stop();
    }

    static void testDnsOverProxy(int socksPort) throws Exception {
        // fake TCP DNS server; the proxy test server redirects port 53 to it
        ServerSocket dns = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        dnsRedirectPort = dns.getLocalPort();
        new Thread(() -> {
            try (Socket c = dns.accept()) {
                DataInputStream in = new DataInputStream(c.getInputStream());
                int len = in.readUnsignedShort();
                byte[] q = new byte[len];
                in.readFully(q);
                DataOutputStream out = new DataOutputStream(c.getOutputStream());
                byte[] r = ("answer:" + new String(q)).getBytes();
                out.writeShort(r.length);
                out.write(r);
            } catch (IOException ignored) {
            }
        }).start();
        Collector sink = new Collector();
        ProxyConnector pc = new ProxyConnector(ProxyConfig.parse("socks5://user:p%ss@127.0.0.1:" + socksPort));
        UdpForwarder f = new UdpForwarder(sink, null, pc);
        f.start();
        byte[] q = "query".getBytes();
        byte[] dnsIp = {1, 1, 1, 1};
        byte[] pkt = Packets.buildUdp(CLIENT, 53535, dnsIp, 53, q, 0, q.length);
        f.handle(Packets.parse(pkt, pkt.length));
        Packets.Ip r = sink.next(5000);
        check(r != null && r.srcPort == 53 && Arrays.equals(r.src, dnsIp) && r.dstPort == 53535
                && new String(r.buf, r.payloadOff, r.payloadLen).equals("answer:query"), "DNS sent over TCP through the proxy");
        f.stop();
    }

    static volatile int dnsRedirectPort = -1;

    // ---- helper servers -------------------------------------------------------------------------------

    static int startEchoServer() throws IOException {
        ServerSocket ss = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        daemon(() -> {
            while (true) {
                Socket c = ss.accept();
                daemon(() -> {
                    try (c) {
                        InputStream in = c.getInputStream();
                        OutputStream out = c.getOutputStream();
                        byte[] b = new byte[8192];
                        int n;
                        while ((n = in.read(b)) > 0) out.write(b, 0, n);
                    }
                    return null;
                });
            }
        });
        return ss.getLocalPort();
    }

    static int startTinyWeb() throws IOException {
        ServerSocket ss = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        daemon(() -> {
            while (true) {
                try (Socket c = ss.accept()) {
                    String head = ProxyConnector.readHttpHead(c.getInputStream());
                    String path = head.split(" ")[1];
                    String body = "path=" + path + "\n" + head;
                    c.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length() + "\r\n\r\n" + body).getBytes());
                }
            }
        });
        return ss.getLocalPort();
    }

    static int startSocks5(boolean auth) throws IOException {
        ServerSocket ss = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        daemon(() -> {
            while (true) {
                Socket c = ss.accept();
                daemon(() -> {
                    try (c) {
                        DataInputStream in = new DataInputStream(c.getInputStream());
                        OutputStream out = c.getOutputStream();
                        if (in.read() != 5) return null;
                        int n = in.read();
                        byte[] m = new byte[n];
                        in.readFully(m);
                        out.write(new byte[]{5, (byte) (auth ? 2 : 0)});
                        if (auth) {
                            in.read();
                            byte[] u = new byte[in.read()];
                            in.readFully(u);
                            byte[] p = new byte[in.read()];
                            in.readFully(p);
                            boolean ok = new String(u).equals("user") && new String(p).equals("p%ss");
                            out.write(new byte[]{1, (byte) (ok ? 0 : 1)});
                            if (!ok) return null;
                        }
                        byte[] h = new byte[4];
                        in.readFully(h);
                        String host;
                        if (h[3] == 1) {
                            byte[] ip = new byte[4];
                            in.readFully(ip);
                            host = InetAddress.getByAddress(ip).getHostAddress();
                        } else if (h[3] == 3) {
                            byte[] d = new byte[in.read()];
                            in.readFully(d);
                            host = new String(d);
                        } else {
                            byte[] ip = new byte[16];
                            in.readFully(ip);
                            host = InetAddress.getByAddress(ip).getHostAddress();
                        }
                        int port = in.readUnsignedShort();
                        if (port == 53 && dnsRedirectPort > 0) {
                            host = "127.0.0.1";
                            port = dnsRedirectPort;
                        }
                        Socket up;
                        try {
                            up = new Socket(host, port);
                        } catch (IOException e) {
                            out.write(new byte[]{5, 5, 0, 1, 0, 0, 0, 0, 0, 0});
                            return null;
                        }
                        out.write(new byte[]{5, 0, 0, 1, 127, 0, 0, 1, 0, 0});
                        relay(c, in, up);
                    }
                    return null;
                });
            }
        });
        return ss.getLocalPort();
    }

    static int startHttpProxy(boolean auth) throws IOException {
        ServerSocket ss = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        String expected = "Proxy-Authorization: Basic " + Base64.getEncoder().encodeToString("user:p%ss".getBytes());
        daemon(() -> {
            while (true) {
                Socket c = ss.accept();
                daemon(() -> {
                    try (c) {
                        InputStream in = c.getInputStream();
                        String head = ProxyConnector.readHttpHead(in);
                        if (auth && !head.contains(expected)) {
                            c.getOutputStream().write("HTTP/1.1 407 Auth\r\n\r\n".getBytes());
                            return null;
                        }
                        String[] hp = head.split(" ")[1].split(":");
                        Socket up = new Socket(hp[0], Integer.parseInt(hp[1]));
                        c.getOutputStream().write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes());
                        relay(c, in, up);
                    }
                    return null;
                });
            }
        });
        return ss.getLocalPort();
    }

    static void relay(Socket c, InputStream cin, Socket up) throws Exception {
        Thread t = new Thread(() -> {
            try {
                up.getInputStream().transferTo(c.getOutputStream());
                c.shutdownOutput();
            } catch (IOException ignored) {
            }
        });
        t.start();
        try {
            cin.transferTo(up.getOutputStream());
            up.shutdownOutput();
        } catch (IOException ignored) {
        }
        t.join();
        up.close();
    }

    static void daemon(Callable<?> r) {
        Thread t = new Thread(() -> {
            try {
                r.call();
            } catch (Exception ignored) {
            }
        });
        t.setDaemon(true);
        t.start();
    }

    // ---- independent checksum verification ------------------------------------------------------------

    static boolean checksumsOk(byte[] p) {
        int v = (p[0] >> 4) & 0xF;
        int l4, len, proto;
        byte[] src, dst;
        if (v == 4) {
            if (fold(sum(p, 0, 20)) != 0xFFFF) return false;
            l4 = 20;
            len = Packets.u16(p, 2) - 20;
            proto = p[9];
            src = Arrays.copyOfRange(p, 12, 16);
            dst = Arrays.copyOfRange(p, 16, 20);
        } else {
            l4 = 40;
            len = Packets.u16(p, 4);
            proto = p[6];
            src = Arrays.copyOfRange(p, 8, 24);
            dst = Arrays.copyOfRange(p, 24, 40);
        }
        long s = sum(src, 0, src.length) + sum(dst, 0, dst.length) + proto + len + sum(p, l4, len);
        return fold(s) == 0xFFFF;
    }

    static long sum(byte[] b, int off, int len) {
        long s = 0;
        for (int i = 0; i < len; i += 2) {
            int hi = b[off + i] & 0xFF;
            int lo = i + 1 < len ? b[off + i + 1] & 0xFF : 0;
            s += (hi << 8) | lo;
        }
        return s;
    }

    static int fold(long s) {
        while ((s >> 16) != 0) s = (s & 0xFFFF) + (s >> 16);
        return (int) s;
    }
}
