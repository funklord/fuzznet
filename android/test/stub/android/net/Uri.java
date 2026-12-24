/* A stand-in for Android's class; see ../content/ContentProvider.java. */
package android.net;

public class Uri {
	private final String text;

	private Uri(String text) { this.text = text; }
	public static Uri parse(String text) { return new Uri(text); }
	@Override public String toString() { return text; }
}
