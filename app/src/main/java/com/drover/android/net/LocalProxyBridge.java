package com.drover.android.net;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * A plain HTTP proxy on 127.0.0.1 that the VPN advertises as the system proxy for the routed apps
 * (Android 10+). Apps that honour the proxy setting (Discord's HTTP and WebSocket client does) then hand
 * over host names instead of IP addresses, so DNS is resolved by the real proxy. Each request is forwarded
 * through the configured upstream proxy, adding HTTP Basic auth or translating to SOCKS5 as needed — the
 * same thing ProxyTranslator.pas does for the desktop client, and what --proxy-server does for Electron.
 */
public final class LocalProxyBridge {

    private final Connector upstream;
    private final ExecutorService pool = Executors.newCachedThreadPool(new java.util.concurrent.ThreadFactory() {
        @Override
        public Thread newThread(Runnable r) {
            Thread t = new Thread(r, "drover-bridge");
            t.setDaemon(true);
            return t;
        }
    });
    private ServerSocket server;
    private volatile boolean running;

    public LocalProxyBridge(Connector upstream) {
        this.upstream = upstream;
    }

    /** Starts listening on a free loopback port and returns it. */
    public int start() throws IOException {
        server = new ServerSocket();
        server.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 64);
        running = true;
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                acceptLoop();
            }
        }, "drover-bridge-accept");
        t.setDaemon(true);
        t.start();
        return server.getLocalPort();
    }

    public void stop() {
        running = false;
        try {
            if (server != null) server.close();
        } catch (IOException ignored) {
        }
        pool.shutdownNow();
    }

    private void acceptLoop() {
        while (running) {
            try {
                final Socket c = server.accept();
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        serve(c);
                    }
                });
            } catch (IOException | RuntimeException e) {
                if (!running) return;
            }
        }
    }

    private void serve(Socket client) {
        Socket up = null;
        try {
            client.setTcpNoDelay(true);
            client.setSoTimeout(30_000);
            InputStream cin = new BufferedInputStream(client.getInputStream());
            OutputStream cout = client.getOutputStream();
            String head = ProxyConnector.readHttpHead(cin);
            String[] lines = head.split("\r\n");
            String[] req = lines[0].split(" ");
            if (req.length < 3) throw new IOException("Bad request line");
            String method = req[0];

            if (method.equalsIgnoreCase("CONNECT")) {
                HostPort hp = HostPort.parse(req[1], 443);
                try {
                    up = upstream.connect(hp.host, hp.port);
                } catch (IOException e) {
                    Log.d("bridge CONNECT " + req[1] + " failed: " + e.getMessage());
                    cout.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    return;
                }
                cout.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                cout.flush();
            } else {
                // Plain http://host/path request: open a tunnel to the origin and send it in origin form.
                URI uri = URI.create(req[1]);
                if (uri.getHost() == null) throw new IOException("Not a proxy request: " + req[1]);
                int port = uri.getPort() > 0 ? uri.getPort() : 80;
                String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
                if (uri.getRawQuery() != null) path += "?" + uri.getRawQuery();
                try {
                    up = upstream.connect(uri.getHost(), port);
                } catch (IOException e) {
                    cout.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    return;
                }
                StringBuilder sb = new StringBuilder();
                sb.append(method).append(' ').append(path).append(' ').append(req[2]).append("\r\n");
                for (int i = 1; i < lines.length; i++) {
                    String l = lines[i];
                    if (l.isEmpty()) continue;
                    String lower = l.toLowerCase(Locale.ROOT);
                    if (lower.startsWith("proxy-connection:") || lower.startsWith("proxy-authorization:")
                            || lower.startsWith("connection:")) continue;
                    sb.append(l).append("\r\n");
                }
                sb.append("Connection: close\r\n\r\n");
                up.getOutputStream().write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
            }

            client.setSoTimeout(0);
            pipe(cin, client, up);
        } catch (IOException | RuntimeException e) {
            // client went away or sent something we don't understand
        } finally {
            ProxyConnector.closeQuietly(up);
            ProxyConnector.closeQuietly(client);
        }
    }

    /** Copies data both ways until both directions are finished, then closes both sockets. */
    private void pipe(InputStream clientIn, final Socket client, Socket up) throws IOException {
        final InputStream upIn = up.getInputStream();
        OutputStream upOut = up.getOutputStream();
        final OutputStream clientOut = client.getOutputStream();
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                copy(upIn, clientOut, client);
            }
        }, "drover-bridge-down");
        t.setDaemon(true);
        t.start();
        copy(clientIn, upOut, up);
        try {
            t.join();
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    private static void copy(InputStream in, OutputStream out, Socket outSocket) {
        byte[] buf = new byte[16384];
        try {
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            outSocket.shutdownOutput();
        } catch (IOException e) {
            ProxyConnector.closeQuietly(outSocket);
        }
    }

    static final class HostPort {
        final String host;
        final int port;

        HostPort(String host, int port) {
            this.host = host;
            this.port = port;
        }

        static HostPort parse(String s, int defPort) throws IOException {
            if (s.startsWith("[")) {
                int end = s.indexOf(']');
                if (end < 0) throw new IOException("Bad host");
                String h = s.substring(1, end);
                int port = defPort;
                if (end + 1 < s.length() && s.charAt(end + 1) == ':') port = parsePort(s.substring(end + 2));
                return new HostPort(h, port);
            }
            int c = s.lastIndexOf(':');
            if (c < 0) return new HostPort(s, defPort);
            return new HostPort(s.substring(0, c), parsePort(s.substring(c + 1)));
        }

        private static int parsePort(String p) throws IOException {
            try {
                int v = Integer.parseInt(p);
                if (v < 1 || v > 65535) throw new IOException("Bad port");
                return v;
            } catch (NumberFormatException e) {
                throw new IOException("Bad port");
            }
        }
    }
}
