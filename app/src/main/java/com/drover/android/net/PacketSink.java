package com.drover.android.net;

/** Where finished IP packets go (the TUN device on Android, a test harness on a PC). */
public interface PacketSink {
    void write(byte[] packet);
}
