/* A stand-in for Android's class; see ContentProvider.java. */
package android.content;

import android.os.Bundle;
import android.os.RemoteException;

public class ContentProviderClient implements AutoCloseable {
	public Bundle call(String method, String arg, Bundle extras) throws RemoteException { return null; }
	@Override public void close() {}
}
