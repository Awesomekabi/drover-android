package com.drover.android.net;

/** Tiny logging shim so the networking code has no Android dependency (and can be tested on a PC). */
public final class Log {
    public interface Sink {
        void log(String msg);
    }

    private static volatile Sink sink = new Sink() {
        @Override
        public void log(String msg) {
            System.err.println("[drover] " + msg);
        }
    };

    public static void setSink(Sink s) {
        sink = s;
    }

    public static void d(String msg) {
        Sink s = sink;
        if (s != null) s.log(msg);
    }

    private Log() {
    }
}
