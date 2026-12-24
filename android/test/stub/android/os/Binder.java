/* A stand-in for Android's class; see ../content/ContentProvider.java. The
 * caller's uid is set by the test. */
package android.os;

public class Binder {
	public static int calling_uid;

	public static int getCallingUid() { return calling_uid; }
}
