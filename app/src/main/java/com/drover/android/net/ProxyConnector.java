package com.drover.android.net;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Opens TCP connections to a target, either directly or through the configured HTTP / SOCKS5 proxy.
 * This is the Android counterpart of ProxyTranslator.pas: HTTP CONNECT with optional Basic auth,
 * or a SOCKS5 CONNECT (optionally with username/password).
 */
public final class ProxyConnector implements Connector {

    private static final int CONNECT_TIMEOUT_MS = 10_000;
    private static final int HANDSHAKE_TIMEOUT_MS = 10_000;
    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");

    private final ProxyConfig cfg;

    public ProxyConnector(ProxyConfig cfg) {
        this.cfg = cfg;
    }

    public ProxyConfig config() {
        return cfg;
    }

    @Override
    public Socket connect(String host, int port) throws IOException {
        // This app is never part of its own VPN (only the chosen apps are), so plain sockets go
        // straight to the real network and never loop back into the tunnel.
        Socket s = new Socket();
        boolean ok = false;
        try {
            s.setTcpNoDelay(true);
            if (!cfg.isUsable()) {
                s.connect(new InetSocketAddress(InetAddress.getByName(host), port), CONNECT_TIMEOUT_MS);
            } else {
                s.connect(new InetSocketAddress(cfg.host, cfg.port), CONNECT_TIMEOUT_MS);
                s.setSoTimeout(HANDSHAKE_TIMEOUT_MS);
                if (cfg.isSocks5()) socks5Handshake(s, host, port);
                else httpConnectHandshake(s, host, port);
                s.setSoTimeout(0);
            }
            ok = true;
            return s;
        } finally {
            if (!ok) closeQuietly(s);
        }
    }

    private void httpConnectHandshake(Socket s, String host, int port) throws IOException {
        String authority = (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + port;
        StringBuilder req = new StringBuilder();
        req.append("CONNECT ").append(authority).append(" HTTP/1.1\r\n");
        req.append("Host: ").append(authority).append("\r\n");
        if (cfg.isAuth()) {
            String token = Base64.getEncoder().encodeToString(
                    (cfg.login + ":" + cfg.password).getBytes(StandardCharsets.UTF_8));
            req.append("Proxy-Authorization: Basic ").append(token).append("\r\n");
        }
        req.append("\r\n");
        OutputStream out = s.getOutputStream();
        out.write(req.toString().getBytes(StandardCharsets.ISO_8859_1));
        out.flush();

        String head = readHttpHead(s.getInputStream());
        int sp = head.indexOf(' ');
        if (sp < 0 || head.length() < sp + 4 || head.charAt(sp + 1) != '2') {
            String firstLine = head.split("\r\n", 2)[0];
            throw new IOException("Proxy refused CONNECT: " + firstLine);
        }
    }

    /** Reads an HTTP response/request head byte by byte (never reads past the blank line). */
    static String readHttpHead(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(256);
        int state = 0;
        while (state < 4) {
            int b = in.read();
            if (b < 0) throw new EOFException("Connection closed during HTTP header");
            buf.write(b);
            if (buf.size() > 65536) throw new IOException("HTTP header too large");
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') state++;
            else state = (b == '\r') ? 1 : 0;
        }
        return buf.toString("ISO-8859-1");
    }

    private void socks5Handshake(Socket s, String host, int port) throws IOException {
        InputStream in = s.getInputStream();
        OutputStream out = s.getOutputStream();

        if (cfg.isAuth()) out.write(new byte[]{5, 2, 0, 2});
        else out.write(new byte[]{5, 1, 0});
        out.flush();

        byte[] reply = readExact(in, 2);
        if (reply[0] != 5) throw new IOException("Not a SOCKS5 proxy");
        int method = reply[1] & 0xFF;
        if (method == 2 && cfg.isAuth()) {
            byte[] u = cfg.login.getBytes(StandardCharsets.UTF_8);
            byte[] p = cfg.password.getBytes(StandardCharsets.UTF_8);
            if (u.length > 255 || p.length > 255) throw new IOException("SOCKS5 login too long");
            ByteArrayOutputStream a = new ByteArrayOutputStream();
            a.write(1);
            a.write(u.length);
            a.write(u, 0, u.length);
            a.write(p.length);
            a.write(p, 0, p.length);
            out.write(a.toByteArray());
            out.flush();
            byte[] ar = readExact(in, 2);
            if (ar[1] != 0) throw new IOException("SOCKS5 login rejected");
        } else if (method != 0) {
            throw new IOException("SOCKS5 proxy wants an unsupported login method");
        }

        ByteArrayOutputStream r = new ByteArrayOutputStream();
        r.write(new byte[]{5, 1, 0}, 0, 3);
        byte[] ip = literalAddress(host);
        if (ip != null && ip.length == 4) {
            r.write(1);
            r.write(ip, 0, 4);
        } else if (ip != null && ip.length == 16) {
            r.write(4);
            r.write(ip, 0, 16);
        } else {
            byte[] h = host.getBytes(StandardCharsets.US_ASCII);
            if (h.length > 255) throw new IOException("Host name too long");
            r.write(3);
            r.write(h.length);
            r.write(h, 0, h.length);
        }
        r.write((port >> 8) & 0xFF);
        r.write(port & 0xFF);
        out.write(r.toByteArray());
        out.flush();

        byte[] head = readExact(in, 4);
        if (head[0] != 5) throw new IOException("Bad SOCKS5 reply");
        if (head[1] != 0) throw new IOException("SOCKS5 CONNECT failed, code " + (head[1] & 0xFF));
        int skip;
        switch (head[3]) {
            case 1: skip = 4 + 2; break;
            case 4: skip = 16 + 2; break;
            case 3: skip = (readExact(in, 1)[0] & 0xFF) + 2; break;
            default: throw new IOException("Bad SOCKS5 address type");
        }
        readExact(in, skip);
    }

    /** Parses an IPv4/IPv6 literal without any DNS lookup; returns null for host names. */
    static byte[] literalAddress(String host) {
        try {
            if (IPV4.matcher(host).matches() || host.indexOf(':') >= 0) {
                return InetAddress.getByName(host).getAddress();
            }
        } catch (IOException ignored) {
        }
        return null;
    }

    static byte[] readExact(InputStream in, int n) throws IOException {
        byte[] b = new byte[n];
        int got = 0;
        while (got < n) {
            int r = in.read(b, got, n - got);
            if (r < 0) throw new EOFException("Proxy closed the connection");
            got += r;
        }
        return b;
    }

    static void closeQuietly(Socket s) {
        if (s == null) return;
        try {
            s.close();
        } catch (IOException ignored) {
        }
    }
}
