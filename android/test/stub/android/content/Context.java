/* A stand-in for Android's class; see ContentProvider.java. One app, by its
 * package name and the phone's package manager. */
package android.content;

import android.content.pm.PackageManager;

public class Context {
	private final String name;
	private final PackageManager pm;
	private final ContentResolver resolver = new ContentResolver();

	public Context(String name, PackageManager pm) { this.name = name; this.pm = pm; }
	public String getPackageName() { return name; }
	public PackageManager getPackageManager() { return pm; }
	public ContentResolver getContentResolver() { return resolver; }
}
