package com.drover.android.net;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Proxy setting, parsed exactly like the Windows version's drover.ini "proxy" value:
 * [protocol://][login:password@]host:port   (protocol = http | https | socks5, default http)
 */
public final class ProxyConfig {

    private static final Pattern PATTERN = Pattern.compile(
            "^(?:([a-z\\d]+)://)?(?:([^:]+):(.+)@)?(.+):(\\d+)/?$", Pattern.CASE_INSENSITIVE);

    public final boolean specified;
    public final String prot;
    public final String login;
    public final String password;
    public final String host;
    public final int port;

    private ProxyConfig(boolean specified, String prot, String login, String password, String host, int port) {
        this.specified = specified;
        this.prot = prot;
        this.login = login;
        this.password = password;
        this.host = host;
        this.port = port;
    }

    public static final ProxyConfig NONE = new ProxyConfig(false, "", "", "", "", 0);

    /** Returns NONE when the value is empty or does not match the expected format. */
    public static ProxyConfig parse(String url) {
        if (url == null) return NONE;
        Matcher m = PATTERN.matcher(url.trim());
        if (!m.matches()) return NONE;

        String prot = m.group(1) == null ? "" : m.group(1).trim().toLowerCase(Locale.ROOT);
        if (prot.isEmpty() || prot.equals("https")) prot = "http";
        String login = m.group(2) == null ? "" : m.group(2).trim();
        String password = m.group(3) == null ? "" : m.group(3).trim();
        String host = m.group(4).trim();
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        int port;
        try {
            port = Integer.parseInt(m.group(5));
        } catch (NumberFormatException e) {
            return NONE;
        }
        if (port < 1 || port > 65535 || host.isEmpty()) return NONE;
        return new ProxyConfig(true, prot, login, password, host, port);
    }

    public boolean isHttp() {
        return specified && prot.equals("http");
    }

    public boolean isSocks5() {
        return specified && prot.equals("socks5");
    }

    public boolean isAuth() {
        return !login.isEmpty() && !password.isEmpty();
    }

    /** True when the value is a proxy this app can actually use. */
    public boolean isUsable() {
        return isHttp() || isSocks5();
    }

    @Override
    public String toString() {
        if (!specified) return "none";
        return prot + "://" + (isAuth() ? login + ":***@" : "") + host + ":" + port;
    }
}
