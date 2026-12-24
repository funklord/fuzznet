/* A stand-in for Android's class; see ../content/ContentProvider.java. It
 * reaches nothing: here_test asks no node. */
package android.net;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

public class LocalSocket {
	public static final int SOCKET_STREAM = 2;

	public LocalSocket(int type) {}
	public void connect(LocalSocketAddress address) throws IOException { throw new IOException("no node here"); }
	public void setSoTimeout(int ms) throws IOException {}
	public OutputStream getOutputStream() throws IOException { throw new IOException("not connected"); }
	public InputStream getInputStream() throws IOException { throw new IOException("not connected"); }
	public void close() throws IOException {}
}
