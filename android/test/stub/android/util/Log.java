/* A stand-in for Android's class; see ../content/ContentProvider.java. What is
 * logged is kept for the test to read. */
package android.util;

import java.util.ArrayList;
import java.util.List;

public final class Log {
	public static final List<String> lines = new ArrayList<>();

	public static int w(String tag, String text) { lines.add("W " + tag + ": " + text); return 0; }
	public static int e(String tag, String text) { lines.add("E " + tag + ": " + text); return 0; }
	public static int i(String tag, String text) { lines.add("I " + tag + ": " + text); return 0; }
}
