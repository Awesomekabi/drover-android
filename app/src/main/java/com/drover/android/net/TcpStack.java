package com.drover.android.net;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * A small user-space TCP endpoint for the TUN device. Every TCP connection an app opens inside the tunnel
 * is terminated here and re-opened through the {@link Connector} (the proxy, or directly in Direct mode).
 * This is what "forces Discord to use the proxy for TCP" on Android, the same job the socket hooks do on Windows.
 *
 * Kept deliberately simple: no window scaling, SACK or timestamps are negotiated; a 64 KB window each way.
 * The TUN link is local and lossless, so retransmission is a basic timer-based safety net.
 */
public final class TcpStack {

    private static final int RCV_BUF = 65535;      // bytes we accept from the app before it must wait
    private static final int SND_BUF = 65535;      // bytes we keep in flight towards the app
    private static final long RTO_MS = 1000;
    private static final long IDLE_MS = 2 * 60 * 60 * 1000L;

    private final PacketSink sink;
    private final Connector connector;
    private final int mtu;
    private final Map<FlowKey, Session> sessions = new ConcurrentHashMap<>();
    private final ExecutorService pool;
    private final ScheduledExecutorService timer;
    private final SecureRandom rnd = new SecureRandom();
    private volatile boolean running = true;

    public TcpStack(PacketSink sink, Connector connector, int mtu) {
        this.sink = sink;
        this.connector = connector;
        this.mtu = mtu;
        this.pool = Executors.newCachedThreadPool(new java.util.concurrent.ThreadFactory() {
            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "drover-tcp");
                t.setDaemon(true);
                return t;
            }
        });
        this.timer = Executors.newSingleThreadScheduledExecutor(new java.util.concurrent.ThreadFactory() {
            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "drover-tcp-timer");
                t.setDaemon(true);
                return t;
            }
        });
        timer.scheduleWithFixedDelay(new Runnable() {
            @Override
            public void run() {
                tick();
            }
        }, 250, 250, TimeUnit.MILLISECONDS);
    }

    public int sessionCount() {
        return sessions.size();
    }

    public void stop() {
        running = false;
        for (Session s : sessions.values()) s.abort(false);
        sessions.clear();
        timer.shutdownNow();
        pool.shutdownNow();
    }

    /** Called from the TUN reader thread for every TCP packet. */
    public void handle(Packets.Ip p) {
        if (!running) return;
        FlowKey key = new FlowKey(p.src, p.srcPort, p.dst, p.dstPort);
        Session s = sessions.get(key);
        if (s == null) {
            if ((p.flags & Packets.TCP_SYN) != 0 && (p.flags & Packets.TCP_ACK) == 0) {
                final Session ns = new Session(key, p);
                sessions.put(key, ns);
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        ns.connect();
                    }
                });
            } else if ((p.flags & Packets.TCP_RST) == 0) {
                sendRstFor(p);
            }
            return;
        }
        s.onPacket(p);
    }

    private void sendRstFor(Packets.Ip p) {
        int segLen = p.payloadLen + ((p.flags & Packets.TCP_SYN) != 0 ? 1 : 0) + ((p.flags & Packets.TCP_FIN) != 0 ? 1 : 0);
        if ((p.flags & Packets.TCP_ACK) != 0) {
            sink.write(Packets.buildTcp(p.dst, p.dstPort, p.src, p.srcPort, p.ack, 0, Packets.TCP_RST, 0, 0, null, 0, 0));
        } else {
            sink.write(Packets.buildTcp(p.dst, p.dstPort, p.src, p.srcPort, 0, p.seq + segLen,
                    Packets.TCP_RST | Packets.TCP_ACK, 0, 0, null, 0, 0));
        }
    }

    private void tick() {
        long now = System.currentTimeMillis();
        for (Session s : sessions.values()) {
            try {
                s.onTimer(now);
            } catch (RuntimeException e) {
                Log.d("tcp timer: " + e);
            }
        }
    }

    private static boolean seqGt(int a, int b) {
        return a - b > 0;
    }

    private final class Session {
        final FlowKey key;     // key.src/srcPort = the app, key.dst/dstPort = where it wants to go
        final int mss;
        final int maxMss;
        final int iss;

        int rcvNxt;            // next byte expected from the app
        int sndUna;            // oldest byte we sent that the app has not acknowledged
        int sndNxt;            // next sequence number we will send
        int bufSeq;            // sequence number of unacked[0]
        int clientWindow;
        final byte[] unacked = new byte[SND_BUF];
        int unackedLen;

        final ArrayDeque<byte[]> rxQueue = new ArrayDeque<>();
        int rxQueued;
        int lastAdvWindow = RCV_BUF;

        boolean synAckSent, established, clientFin, finSent, finAcked, writerDone, closed;
        int finSeq;
        long synAckTime, lastAckProgress, lastActivity = System.currentTimeMillis();
        int retries;

        Socket sock;
        InputStream in;
        OutputStream out;

        Session(FlowKey key, Packets.Ip syn) {
            this.key = key;
            this.maxMss = mtu - (key.src.length == 4 ? 40 : 60);
            this.mss = syn.mss > 0 ? Math.min(syn.mss, maxMss) : Math.min(536, maxMss);
            this.rcvNxt = syn.seq + 1;
            this.clientWindow = syn.window;
            this.iss = rnd.nextInt();
            this.sndUna = iss;
            this.sndNxt = iss + 1;
            this.bufSeq = iss + 1;
        }

        // ---- outgoing connection -------------------------------------------------------------

        void connect() {
            Socket so;
            String target = "?";
            try {
                target = InetAddress.getByAddress(key.dst).getHostAddress();
                so = connector.connect(target, key.dstPort);
            } catch (IOException e) {
                Log.d("TCP connect to " + target + ":" + key.dstPort + " failed: " + e.getMessage());
                synchronized (this) {
                    if (!closed) {
                        segment(0, Packets.TCP_RST | Packets.TCP_ACK, null, 0, 0, 0);
                        closeLocked();
                    }
                }
                return;
            }
            synchronized (this) {
                if (closed) {
                    ProxyConnector.closeQuietly(so);
                    return;
                }
                try {
                    sock = so;
                    in = so.getInputStream();
                    out = so.getOutputStream();
                } catch (IOException e) {
                    segment(0, Packets.TCP_RST | Packets.TCP_ACK, null, 0, 0, 0);
                    closeLocked();
                    return;
                }
                synAckSent = true;
                synAckTime = System.currentTimeMillis();
                sendSynAck();
            }
            try {
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        writerLoop();
                    }
                });
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        readerLoop();
                    }
                });
            } catch (RuntimeException e) {
                abort(true);
            }
        }

        // ---- packets from the app ------------------------------------------------------------

        synchronized void onPacket(Packets.Ip p) {
            if (closed) return;
            lastActivity = System.currentTimeMillis();
            int flags = p.flags;

            if ((flags & Packets.TCP_RST) != 0) {
                closeLocked();
                return;
            }
            if ((flags & Packets.TCP_SYN) != 0) {
                if (synAckSent && !established) sendSynAck(); // the app retransmitted its SYN
                return;
            }
            if (!synAckSent || (flags & Packets.TCP_ACK) == 0) return;

            int a = p.ack;
            if (seqGt(a, sndUna) && !seqGt(a, sndNxt)) {
                sndUna = a;
                established = true;
                int dataEnd = finSent ? finSeq : sndNxt;
                int ackedData = (seqGt(a, dataEnd) ? dataEnd : a) - bufSeq;
                if (ackedData > 0) {
                    System.arraycopy(unacked, ackedData, unacked, 0, unackedLen - ackedData);
                    unackedLen -= ackedData;
                    bufSeq += ackedData;
                }
                if (finSent && seqGt(a, finSeq)) finAcked = true;
                lastAckProgress = System.currentTimeMillis();
                retries = 0;
            }
            if (!established) return;
            clientWindow = p.window;

            int len = p.payloadLen;
            int off = p.payloadOff;
            boolean fin = (flags & Packets.TCP_FIN) != 0;
            if (len > 0 || fin) {
                int diff = rcvNxt - p.seq;
                if (diff > 0) {
                    if (diff < len) {          // partly old data: trim what we already have
                        off += diff;
                        len -= diff;
                    } else if (fin && diff == len && !clientFin) {
                        len = 0;              // only the FIN is new
                    } else {                   // pure retransmission
                        sendAck();
                        notifyAll();
                        return;
                    }
                } else if (diff < 0) {         // a gap: ask again for what we expect
                    sendAck();
                    notifyAll();
                    return;
                }
                if (clientFin) {
                    sendAck();
                } else {
                    int accept = Math.min(len, RCV_BUF - rxQueued);
                    if (accept > 0) {
                        byte[] chunk = new byte[accept];
                        System.arraycopy(p.buf, off, chunk, 0, accept);
                        rxQueue.add(chunk);
                        rxQueued += accept;
                        rcvNxt += accept;
                    }
                    if (fin && accept == len) {
                        rcvNxt += 1;
                        clientFin = true;
                    }
                    sendAck();
                }
            }
            notifyAll();
            maybeFinish();
        }

        // ---- app -> server ---------------------------------------------------------------------

        void writerLoop() {
            try {
                while (true) {
                    byte[] chunk;
                    synchronized (this) {
                        while (!closed && rxQueue.isEmpty() && !clientFin) wait();
                        if (closed) return;
                        if (rxQueue.isEmpty()) {
                            try {
                                sock.shutdownOutput();
                            } catch (IOException ignored) {
                            }
                            writerDone = true;
                            maybeFinish();
                            return;
                        }
                        chunk = rxQueue.poll();
                        rxQueued -= chunk.length;
                    }
                    out.write(chunk);
                    synchronized (this) {
                        int free = RCV_BUF - rxQueued;
                        if (!closed && lastAdvWindow < RCV_BUF / 2 && free - lastAdvWindow >= mss) {
                            sendAck(); // window update so the app can keep sending
                        }
                    }
                }
            } catch (IOException e) {
                abort(true);
            } catch (InterruptedException e) {
                abort(false);
            }
        }

        // ---- server -> app ---------------------------------------------------------------------

        void readerLoop() {
            byte[] buf = new byte[mss];
            try {
                synchronized (this) {
                    while (!closed && !established) wait();
                    if (closed) return;
                }
                while (true) {
                    int allowed;
                    synchronized (this) {
                        while (true) {
                            if (closed) return;
                            int inflight = sndNxt - sndUna;
                            allowed = Math.min(Math.min(mss, clientWindow - inflight), SND_BUF - unackedLen);
                            if (allowed > 0) break;
                            wait();
                        }
                    }
                    int n = in.read(buf, 0, allowed);
                    synchronized (this) {
                        if (closed) return;
                        long now = System.currentTimeMillis();
                        if (sndNxt == sndUna) lastAckProgress = now;
                        lastActivity = now;
                        if (n < 0) {
                            finSeq = sndNxt;
                            finSent = true;
                            sndNxt += 1;
                            segment(finSeq, Packets.TCP_FIN | Packets.TCP_ACK, null, 0, 0, 0);
                            maybeFinish();
                            return;
                        }
                        if (n == 0) continue;
                        System.arraycopy(buf, 0, unacked, unackedLen, n);
                        unackedLen += n;
                        segment(sndNxt, Packets.TCP_PSH | Packets.TCP_ACK, buf, 0, n, 0);
                        sndNxt += n;
                    }
                }
            } catch (IOException e) {
                abort(true);
            } catch (InterruptedException e) {
                abort(false);
            }
        }

        // ---- timers, teardown --------------------------------------------------------------------

        synchronized void onTimer(long now) {
            if (closed) return;
            if (synAckSent && !established) {
                if (now - synAckTime >= RTO_MS) {
                    if (++retries > 5) {
                        closeLocked();
                        return;
                    }
                    synAckTime = now;
                    sendSynAck();
                }
                return;
            }
            if (!established) return; // still connecting upstream
            if (sndNxt != sndUna && now - lastAckProgress >= RTO_MS << Math.min(retries, 4)) {
                if (++retries > 8) {
                    abortLocked(true);
                    return;
                }
                if (unackedLen > 0) {
                    segment(bufSeq, Packets.TCP_PSH | Packets.TCP_ACK, unacked, 0, Math.min(mss, unackedLen), 0);
                } else if (finSent && !finAcked) {
                    segment(finSeq, Packets.TCP_FIN | Packets.TCP_ACK, null, 0, 0, 0);
                }
                lastAckProgress = now;
            }
            if (now - lastActivity > IDLE_MS) abortLocked(true);
        }

        private void maybeFinish() {
            if (!closed && clientFin && finAcked && writerDone) closeLocked();
        }

        void abort(boolean sendRst) {
            synchronized (this) {
                abortLocked(sendRst);
            }
        }

        private void abortLocked(boolean sendRst) {
            if (closed) return;
            if (sendRst && synAckSent) segment(sndNxt, Packets.TCP_RST | Packets.TCP_ACK, null, 0, 0, 0);
            closeLocked();
        }

        private void closeLocked() {
            if (closed) return;
            closed = true;
            sessions.remove(key, this);
            ProxyConnector.closeQuietly(sock);
            rxQueue.clear();
            notifyAll();
        }

        private void sendSynAck() {
            segment(iss, Packets.TCP_SYN | Packets.TCP_ACK, null, 0, 0, maxMss);
        }

        private void sendAck() {
            segment(sndNxt, Packets.TCP_ACK, null, 0, 0, 0);
        }

        private void segment(int seq, int flags, byte[] data, int off, int len, int mssOption) {
            int window = RCV_BUF - rxQueued;
            lastAdvWindow = window;
            sink.write(Packets.buildTcp(key.dst, key.dstPort, key.src, key.srcPort,
                    seq, rcvNxt, flags, window, mssOption, data, off, len));
        }
    }
}
