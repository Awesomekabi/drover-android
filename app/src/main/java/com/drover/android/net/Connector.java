package com.drover.android.net;

import java.io.IOException;
import java.net.Socket;

/** Opens an outgoing TCP connection to host:port (directly or through a proxy). */
public interface Connector {
    Socket connect(String host, int port) throws IOException;
}
