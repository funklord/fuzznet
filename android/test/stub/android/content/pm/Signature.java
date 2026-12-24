/* A stand-in for Android's class; see ../ContentProvider.java. */
package android.content.pm;

public class Signature {
	private final byte[] certificate;

	public Signature(byte[] certificate) { this.certificate = certificate.clone(); }
	public byte[] toByteArray() { return certificate.clone(); }
}
