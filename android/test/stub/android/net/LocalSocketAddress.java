/* A stand-in for Android's class; see ../content/ContentProvider.java. */
package android.net;

public class LocalSocketAddress {
	public enum Namespace { ABSTRACT, RESERVED, FILESYSTEM }

	public LocalSocketAddress(String name, Namespace namespace) {}
}
