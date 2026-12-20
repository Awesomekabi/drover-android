package com.drover.android;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.List;

/** Saved settings (the Android equivalent of drover.ini plus the installer's options). */
public final class Settings {

    public static final String DEFAULT_APPS = "com.discord";

    public static final int PACKET_BUNDLED = 0;
    public static final int PACKET_CUSTOM = 1;
    public static final int PACKET_NONE = 2;

    public static final String CUSTOM_PACKET_FILE = "drover-packet.bin";
    public static final String BUNDLED_PACKET_ASSET = "drover-packet.bin";

    public String proxy = "";
    public boolean direct = true;
    public String apps = DEFAULT_APPS;
    public int packetMode = PACKET_BUNDLED;
    public String customPacketName = "";

    private static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences("drover", Context.MODE_PRIVATE);
    }

    public static Settings load(Context c) {
        SharedPreferences p = prefs(c);
        Settings s = new Settings();
        s.proxy = p.getString("proxy", "");
        s.direct = p.getBoolean("direct", true);
        s.apps = p.getString("apps", DEFAULT_APPS);
        s.packetMode = p.getInt("packetMode", PACKET_BUNDLED);
        s.customPacketName = p.getString("customPacketName", "");
        return s;
    }

    public void save(Context c) {
        prefs(c).edit()
                .putString("proxy", proxy)
                .putBoolean("direct", direct)
                .putString("apps", apps)
                .putInt("packetMode", packetMode)
                .putString("customPacketName", customPacketName)
                .apply();
    }

    public List<String> appList() {
        List<String> out = new ArrayList<>();
        for (String s : apps.split("[\\s,;]+")) {
            s = s.trim();
            if (!s.isEmpty() && !out.contains(s)) out.add(s);
        }
        return out;
    }
}
