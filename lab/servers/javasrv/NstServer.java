// Minimal HTTP/1.1 server on Java JSSE (TLS 1.3), usage: java NstServer <port> <keystore.p12>.
// stateless tickets by default since JDK 13, or stateful with -Djdk.tls.server.enableSessionTicketExtension=false
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.security.KeyStore;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

public class NstServer {
    public static void main(String[] args) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(new FileInputStream(args[1]), "lab".toCharArray());
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
        kmf.init(ks, "lab".toCharArray());
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), null, null);

        SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(
            Integer.parseInt(args[0]), 50, InetAddress.getByName("127.0.0.1"));
        SSLParameters params = ss.getSSLParameters();
        params.setProtocols(new String[] {"TLSv1.3"});
        params.setApplicationProtocols(new String[] {"http/1.1"});
        ss.setSSLParameters(params);

        while (true) {
            SSLSocket sock = (SSLSocket) ss.accept();
            new Thread(() -> {
                try (sock) {
                    sock.startHandshake();
                    InputStream in = sock.getInputStream();
                    byte[] buf = new byte[4096];
                    in.read(buf);
                    OutputStream out = sock.getOutputStream();
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n".getBytes());
                    out.flush();
                } catch (Exception ignored) {
                }
            }).start();
        }
    }
}
