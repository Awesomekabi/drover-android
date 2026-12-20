package com.drover.android;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Typeface;
import android.net.Uri;
import android.net.VpnService;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.drover.android.net.ProxyConfig;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/** The settings screen: the Android counterpart of the Windows installer window. */
public class MainActivity extends Activity implements DroverVpnService.Listener {

    private static final int REQ_VPN = 1;
    private static final int REQ_PACKET_FILE = 2;
    private static final int MAX_PACKET_BYTES = 65000;

    private RadioButton rbProxy, rbDirect, rbPacketBundled, rbPacketCustom, rbPacketNone;
    private EditText etProxy, etApps;
    private TextView tvStatus, tvPacketFile, tvLog;
    private Button btnToggle, btnChooseFile;
    private Settings settings;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        settings = Settings.load(this);
        setContentView(buildUi());
        fillFromSettings();
    }

    @Override
    protected void onStart() {
        super.onStart();
        DroverVpnService.addListener(this);
        onStatusChanged();
    }

    @Override
    protected void onStop() {
        DroverVpnService.removeListener(this);
        saveFromUi();
        super.onStop();
    }

    // ---- UI -----------------------------------------------------------------------------------

    private View buildUi() {
        int pad = dp(16);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);

        TextView title = text("Drover for Android", 24, true);
        root.addView(title);
        root.addView(text("Sends the Discord app's traffic through your proxy and applies the voice chat fix. "
                + "Only the apps listed below are affected.", 14, false));

        tvStatus = text("", 16, true);
        tvStatus.setPadding(0, dp(12), 0, dp(4));
        root.addView(tvStatus);

        root.addView(section("Mode"));
        RadioGroup mode = new RadioGroup(this);
        rbProxy = radio("Use a proxy (HTTP or SOCKS5)");
        rbDirect = radio("Direct mode: no proxy, voice chat fix only");
        mode.addView(rbProxy);
        mode.addView(rbDirect);
        mode.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup g, int id) {
                updateEnabled();
            }
        });
        root.addView(mode);

        etProxy = new EditText(this);
        etProxy.setSingleLine(true);
        etProxy.setHint("http://127.0.0.1:1080  or  socks5://user:pass@host:port");
        etProxy.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        root.addView(etProxy, matchWidth());

        root.addView(section("Apps to route (package names)"));
        etApps = new EditText(this);
        etApps.setSingleLine(true);
        etApps.setHint(Settings.DEFAULT_APPS);
        etApps.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        root.addView(etApps, matchWidth());
        root.addView(text("Discord is com.discord. Separate several apps with commas.", 12, false));

        root.addView(section("Extra voice packet (drover-packet.bin)"));
        RadioGroup packet = new RadioGroup(this);
        rbPacketBundled = radio("Use the bundled drover-packet.bin");
        rbPacketCustom = radio("Use my own file");
        rbPacketNone = radio("None (built-in fix only)");
        packet.addView(rbPacketBundled);
        packet.addView(rbPacketCustom);
        packet.addView(rbPacketNone);
        packet.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup g, int id) {
                updateEnabled();
            }
        });
        root.addView(packet);

        LinearLayout fileRow = new LinearLayout(this);
        fileRow.setOrientation(LinearLayout.HORIZONTAL);
        btnChooseFile = new Button(this);
        btnChooseFile.setText("Choose file…");
        btnChooseFile.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                chooseFile();
            }
        });
        fileRow.addView(btnChooseFile);
        tvPacketFile = text("", 13, false);
        tvPacketFile.setPadding(dp(12), 0, 0, 0);
        fileRow.addView(tvPacketFile);
        root.addView(fileRow);
        root.addView(text("Sent before the built-in fix at the start of each voice connection. "
                + "It is read again every time, so you can swap it without restarting.", 12, false));

        btnToggle = new Button(this);
        btnToggle.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                toggle();
            }
        });
        LinearLayout.LayoutParams lp = matchWidth();
        lp.topMargin = dp(20);
        root.addView(btnToggle, lp);

        TextView tip = text("After you start or stop, close Discord completely (swipe it away from recent apps) "
                + "and open it again so all its connections use the new settings.", 13, false);
        tip.setPadding(0, dp(8), 0, 0);
        root.addView(tip);

        root.addView(section("Log"));
        tvLog = text("", 11, false);
        tvLog.setTypeface(Typeface.MONOSPACE);
        tvLog.setTextIsSelectable(true);
        root.addView(tvLog);

        ScrollView scroll = new ScrollView(this);
        scroll.addView(root);
        return scroll;
    }

    private TextView text(String s, int sp, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private TextView section(String s) {
        TextView t = text(s, 15, true);
        t.setPadding(0, dp(18), 0, dp(2));
        return t;
    }

    private RadioButton radio(String s) {
        RadioButton r = new RadioButton(this);
        r.setText(s);
        r.setId(View.generateViewId());
        return r;
    }

    private LinearLayout.LayoutParams matchWidth() {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private void fillFromSettings() {
        etProxy.setText(settings.proxy);
        etApps.setText(settings.apps);
        (settings.direct ? rbDirect : rbProxy).setChecked(true);
        switch (settings.packetMode) {
            case Settings.PACKET_CUSTOM: rbPacketCustom.setChecked(true); break;
            case Settings.PACKET_NONE: rbPacketNone.setChecked(true); break;
            default: rbPacketBundled.setChecked(true); break;
        }
        updatePacketLabel();
        updateEnabled();
    }

    private void saveFromUi() {
        settings.proxy = etProxy.getText().toString().trim();
        settings.direct = rbDirect.isChecked();
        String apps = etApps.getText().toString().trim();
        settings.apps = apps.isEmpty() ? Settings.DEFAULT_APPS : apps;
        settings.packetMode = rbPacketCustom.isChecked() ? Settings.PACKET_CUSTOM
                : rbPacketNone.isChecked() ? Settings.PACKET_NONE : Settings.PACKET_BUNDLED;
        settings.save(this);
    }

    private void updateEnabled() {
        etProxy.setEnabled(rbProxy.isChecked());
        btnChooseFile.setEnabled(rbPacketCustom.isChecked());
    }

    private void updatePacketLabel() {
        File f = new File(getFilesDir(), Settings.CUSTOM_PACKET_FILE);
        if (f.exists()) {
            String name = settings.customPacketName.isEmpty() ? Settings.CUSTOM_PACKET_FILE : settings.customPacketName;
            tvPacketFile.setText(name + " (" + f.length() + " bytes)");
        } else {
            tvPacketFile.setText("No file chosen");
        }
    }

    @Override
    public void onStatusChanged() {
        boolean on = DroverVpnService.isRunning();
        tvStatus.setText(DroverVpnService.status());
        btnToggle.setText(on ? "Stop" : "Start");
        tvLog.setText(DroverVpnService.logText());
    }

    // ---- actions --------------------------------------------------------------------------------

    private void toggle() {
        saveFromUi();
        if (DroverVpnService.isRunning()) {
            startService(new Intent(this, DroverVpnService.class).setAction(DroverVpnService.ACTION_STOP));
            return;
        }
        if (!settings.direct && !ProxyConfig.parse(settings.proxy).isUsable()) {
            Toast.makeText(this, "Enter a proxy like http://127.0.0.1:1080 or socks5://host:port, "
                    + "or choose Direct mode.", Toast.LENGTH_LONG).show();
            return;
        }
        if (settings.packetMode == Settings.PACKET_CUSTOM
                && !new File(getFilesDir(), Settings.CUSTOM_PACKET_FILE).exists()) {
            Toast.makeText(this, "Choose a packet file first, or pick another option.", Toast.LENGTH_LONG).show();
            return;
        }
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) startActivityForResult(prepare, REQ_VPN);
        else startVpn();
    }

    private void startVpn() {
        startService(new Intent(this, DroverVpnService.class).setAction(DroverVpnService.ACTION_START));
    }

    private void chooseFile() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        startActivityForResult(i, REQ_PACKET_FILE);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) startVpn();
            else Toast.makeText(this, "Drover needs the VPN permission to work.", Toast.LENGTH_LONG).show();
        } else if (requestCode == REQ_PACKET_FILE && resultCode == RESULT_OK && data != null && data.getData() != null) {
            importPacket(data.getData());
        }
    }

    private void importPacket(Uri uri) {
        File dst = new File(getFilesDir(), Settings.CUSTOM_PACKET_FILE);
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new IOException("cannot open file");
            byte[] bytes = DroverVpnService.readAll(in);
            if (bytes.length == 0) throw new IOException("the file is empty");
            if (bytes.length > MAX_PACKET_BYTES) throw new IOException("the file is larger than one UDP packet");
            try (OutputStream out = new FileOutputStream(dst)) {
                out.write(bytes);
            }
            settings.customPacketName = displayName(uri);
            settings.save(this);
            updatePacketLabel();
        } catch (IOException | SecurityException e) {
            Toast.makeText(this, "Could not use that file: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private String displayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) return c.getString(0);
        } catch (RuntimeException ignored) {
        }
        return Settings.CUSTOM_PACKET_FILE;
    }
}
