/* A STAND-IN for Android's class, with only what FuzznetHere uses, so that
 * here_test runs it on a desktop JVM. The names are Android's. */
package android.content;

import android.content.pm.ProviderInfo;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;

public abstract class ContentProvider {
	private Context context;

	public void attachInfo(Context context, ProviderInfo info) { this.context = context; }
	public final Context getContext() { return context; }
	public Bundle call(String method, String arg, Bundle extras) { return null; }
	public abstract boolean onCreate();
	public abstract Cursor query(Uri u, String[] p, String s, String[] a, String o);
	public abstract String getType(Uri u);
	public abstract Uri insert(Uri u, ContentValues v);
	public abstract int delete(Uri u, String s, String[] a);
	public abstract int update(Uri u, ContentValues v, String s, String[] a);
}
