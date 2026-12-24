/* A stand-in for Android's class; see ../content/ContentProvider.java. This
 * process's uid is set by the test. */
package android.os;

public class Process {
	public static int my_uid;

	public static int myUid() { return my_uid; }
}
