import com.drover.android.net.*;
import java.io.*;
import java.net.*;

/** Kernel-TCP test: frames from a real Linux TUN arrive on a socket; TCP is redirected to a local server. */
public class TunHarness {
    public static void main(String[] a) throws Exception {
        int targetPort = Integer.parseInt(a[0]);
        ServerSocket ss = new ServerSocket(9999, 1, InetAddress.getByName("127.0.0.1"));
        System.out.println("READY"); System.out.flush();
        Socket s = ss.accept();
        DataInputStream in = new DataInputStream(new BufferedInputStream(s.getInputStream()));
        DataOutputStream out = new DataOutputStream(new BufferedOutputStream(s.getOutputStream()));
        PacketSink sink = p -> { synchronized (out) { try { out.writeShort(p.length); out.write(p); out.flush(); } catch (IOException e) {} } };
        Connector redirect = (host, port) -> new Socket("127.0.0.1", targetPort);
        TcpStack st = new TcpStack(sink, redirect, 1500);
        byte[] buf = new byte[65536];
        while (true) {
            int n = in.readUnsignedShort();
            in.readFully(buf, 0, n);
            Packets.Ip p = Packets.parse(buf, n);
            if (p != null && p.protocol == Packets.PROTO_TCP) st.handle(p);
        }
    }
}
