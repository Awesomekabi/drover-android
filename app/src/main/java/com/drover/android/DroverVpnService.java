package com.drover.android;

import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ProxyInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;

import com.drover.android.net.DroverEngine;
import com.drover.android.net.Log;
import com.drover.android.net.PacketSink;
import com.drover.android.net.UdpForwarder;
import com.drover.android.net.LocalProxyBridge;
import com.drover.android.net.ProxyConfig;
import com.drover.android.net.ProxyConnector;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Per-app VPN that carries only the chosen apps' traffic (Discord by default) and runs it through
 * {@link DroverEngine}: TCP via the proxy (or direct), UDP direct with the voice discovery manipulation.
 */
public class DroverVpnService extends VpnService {

    public static final String ACTION_START = "com.drover.android.START";
    public static final String ACTION_STOP = "com.drover.android.STOP";

    private static final int MTU = 1500;
    private static final String TUN_V4 = "10.111.222.1";
    private static final String TUN_V6 = "fd00:111:222::1";
    private static final String DNS_V4 = "1.1.1.1";
    private static final String DNS_V6 = "2606:4700:4700::1111";

    // ---- status shared with the screen -------------------------------------------------------------

    public interface Listener {
        void onStatusChanged();
    }

    private static final Handler main = new Handler(Looper.getMainLooper());
    private static final List<Listener> listeners = new ArrayList<>();
    private static final ArrayDeque<String> logLines = new ArrayDeque<>();
    private static volatile boolean running;
    private static volatile String status = "Stopped";

    public static boolean isRunning() {
        return running;
    }

    public static String status() {
        return status;
    }

    public static String logText() {
        synchronized (logLines) {
            StringBuilder sb = new StringBuilder();
            for (String l : logLines) sb.append(l).append('\n');
            return sb.toString();
        }
    }

    public static void addListener(Listener l) {
        listeners.add(l);
    }

    public static void removeListener(Listener l) {
        listeners.remove(l);
    }

    private static void setStatus(boolean isRunning, String s) {
        running = isRunning;
        status = s;
        log(s);
        notifyListeners();
    }

    private static void notifyListeners() {
        main.post(new Runnable() {
            @Override
            public void run() {
                for (Listener l : new ArrayList<>(listeners)) l.onStatusChanged();
            }
        });
    }

    static void log(String msg) {
        android.util.Log.i("Drover", msg);
        String line = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date()) + "  " + msg;
        synchronized (logLines) {
            logLines.addLast(line);
            while (logLines.size() > 200) logLines.removeFirst();
        }
        notifyListeners();
    }

    // ---- service ---------------------------------------------------------------------------------

    private ParcelFileDescriptor tun;
    private DroverEngine engine;
    private LocalProxyBridge bridge;
    private Thread readerThread;

    @Override
    public void onCreate() {
        super.onCreate();
        Log.setSink(new Log.Sink() {
            @Override
            public void log(String msg) {
                DroverVpnService.log(msg);
            }
        });
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        if (ACTION_STOP.equals(action)) {
            stopTunnel("Stopped");
            stopSelf();
            return START_NOT_STICKY;
        }
        // ACTION_START from the app, or android.net.VpnService when started as an always-on VPN
        startTunnel();
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        stopTunnel("Stopped (VPN permission was taken by another app)");
        stopSelf();
    }

    @Override
    public void onDestroy() {
        stopTunnel("Stopped");
        super.onDestroy();
    }

    private synchronized void startTunnel() {
        stopTunnel(null);
        Settings s = Settings.load(this);

        ProxyConfig proxy = ProxyConfig.NONE;
        if (!s.direct) {
            proxy = ProxyConfig.parse(s.proxy);
            if (!proxy.isUsable()) {
                setStatus(false, "Invalid proxy. Use http://host:port or socks5://host:port");
                stopSelf();
                return;
            }
        }

        try {
            Builder b = new Builder();
            b.setSession("Drover");
            b.setMtu(MTU);
            b.addAddress(TUN_V4, 32);
            b.addRoute("0.0.0.0", 0);
            b.addDnsServer(DNS_V4);
            try {
                b.addAddress(TUN_V6, 128);
                b.addRoute("::", 0);
                b.addDnsServer(DNS_V6);
            } catch (IllegalArgumentException e) {
                log("IPv6 not available: " + e.getMessage());
            }

            int added = 0;
            for (String pkg : s.appList()) {
                if (pkg.equals(getPackageName())) continue;
                try {
                    b.addAllowedApplication(pkg);
                    added++;
                    log("Routing app: " + pkg);
                } catch (PackageManager.NameNotFoundException e) {
                    log("App not installed: " + pkg);
                }
            }
            if (added == 0) {
                setStatus(false, "None of the chosen apps are installed (is Discord installed?)");
                stopSelf();
                return;
            }

            if (proxy.isUsable() && Build.VERSION.SDK_INT >= 29) {
                bridge = new LocalProxyBridge(new ProxyConnector(proxy));
                int port = bridge.start();
                b.setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", port));
                log("App proxy setting -> 127.0.0.1:" + port + " -> " + proxy);
            }
            if (Build.VERSION.SDK_INT >= 29) b.setMetered(false);

            Intent open = new Intent(this, MainActivity.class);
            b.setConfigureIntent(PendingIntent.getActivity(this, 0, open,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));

            tun = b.establish();
            if (tun == null) {
                setStatus(false, "VPN permission is missing. Open the app and tap Start.");
                cleanup();
                stopSelf();
                return;
            }

            final FileOutputStream tunOut = new FileOutputStream(tun.getFileDescriptor());
            engine = new DroverEngine(new PacketSink() {
                @Override
                public void write(byte[] packet) {
                    synchronized (tunOut) {
                        try {
                            tunOut.write(packet);
                        } catch (IOException ignored) {
                        }
                    }
                }
            }, proxy, new UdpForwarder.DecoySource() {
                @Override
                public byte[] load() {
                    return loadDecoyPacket();
                }
            }, MTU);
            engine.start();

            final FileInputStream tunIn = new FileInputStream(tun.getFileDescriptor());
            final DroverEngine eng = engine;
            readerThread = new Thread(new Runnable() {
                @Override
                public void run() {
                    readLoop(tunIn, eng);
                }
            }, "drover-tun");
            readerThread.start();

            setStatus(true, proxy.isUsable() ? "Running: proxy " + proxy : "Running: Direct mode (voice fix only)");
        } catch (Exception e) {
            setStatus(false, "Failed to start: " + e.getMessage());
            cleanup();
            stopSelf();
        }
    }

    private void readLoop(FileInputStream in, DroverEngine eng) {
        byte[] buf = new byte[32767];
        try {
            while (!Thread.currentThread().isInterrupted()) {
                int n = in.read(buf);
                if (n > 0) {
                    try {
                        eng.handlePacket(buf, n);
                    } catch (RuntimeException e) {
                        log("packet error: " + e);
                    }
                } else if (n < 0) {
                    break;
                }
            }
        } catch (IOException e) {
            // TUN closed: normal when stopping
        }
    }

    private synchronized void stopTunnel(String newStatus) {
        boolean wasActive = tun != null;
        cleanup();
        if (newStatus != null && (wasActive || running)) setStatus(false, newStatus);
    }

    private void cleanup() {
        if (readerThread != null) {
            readerThread.interrupt();
            readerThread = null;
        }
        if (tun != null) {
            try {
                tun.close();
            } catch (IOException ignored) {
            }
            tun = null;
        }
        if (engine != null) {
            engine.stop();
            engine = null;
        }
        if (bridge != null) {
            bridge.stop();
            bridge = null;
        }
    }

    /** Read fresh for every new voice connection, like drover-packet.bin on Windows. */
    private byte[] loadDecoyPacket() {
        Settings s = Settings.load(this);
        try {
            if (s.packetMode == Settings.PACKET_BUNDLED) {
                try (InputStream in = getAssets().open(Settings.BUNDLED_PACKET_ASSET)) {
                    return readAll(in);
                }
            } else if (s.packetMode == Settings.PACKET_CUSTOM) {
                File f = new File(getFilesDir(), Settings.CUSTOM_PACKET_FILE);
                if (!f.exists()) return null;
                try (InputStream in = new FileInputStream(f)) {
                    return readAll(in);
                }
            }
        } catch (IOException e) {
            log("Could not read drover-packet.bin: " + e.getMessage());
        }
        return null;
    }

    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] b = new byte[8192];
        int n;
        while ((n = in.read(b)) > 0) out.write(b, 0, n);
        return out.toByteArray();
    }
}
