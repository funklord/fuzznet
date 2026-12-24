/* A stand-in for Android's class; see ContentProvider.java. */
package android.content;

import android.net.Uri;
import android.os.Bundle;

public class ContentResolver {
	public ContentProviderClient acquireUnstableContentProviderClient(Uri uri) { return null; }
	public Bundle call(Uri uri, String method, String arg, Bundle extras) { return null; }
}
