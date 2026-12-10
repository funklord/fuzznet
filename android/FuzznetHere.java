/*
 * ONE PERSON'S APPS ON ONE PHONE ARE ONE ESTATE, project.md sec 1758.
 *
 * Android gives each app a unix user and a store of its own, so two of one
 * person's cannot share fuzznet's as two programs do on a desktop. Each runs a
 * node of its own instead, and the second joins the first at its first start by
 * a code from `add invite here`, with the same standing: whichever app is
 * removed, the other carries on. This file is the whole of what Android adds.
 *
 * WHO MAY ASK: an app signed with the same key, which the system vouches for
 * on both sides -- the one asked looks at its caller, and the one asking looks
 * only at providers signed as it is. Any app may declare the same action; a
 * stranger's is passed over, or a person's data would be joined to the
 * stranger's estate. NOT BY A PERMISSION of level `signature`, which would say
 * the same in the manifest: two apps of different keys declaring one
 * permission cannot both be installed, so a stranger's app could keep these
 * out of a phone (measured, sec 1758).
 *
 * A consumer copies this file, subclasses it with how to start its node, and
 * declares in its manifest, PACKAGE its application id:
 *
 *   <queries><intent><action android:name="se.vibes.fuzznet.HERE"/></intent></queries>
 *   <provider android:name=".Here" android:authorities="PACKAGE.fuzznet" android:exported="true">
 *     <intent-filter><action android:name="se.vibes.fuzznet.HERE"/></intent-filter>
 *   </provider>
 *
 * and at its node's FIRST start, before it has an estate anybody would miss:
 *
 *   FuzznetHere.join(context, socket);
 *
 * and while it is in front, `hold` from onStart, closed in onStop: Android
 * freezes an app soon after it leaves the screen, and one held by the app in
 * front is neither frozen nor stopped, so the two nodes can speak.
 *
 * The node serves with --udp-port=span, where the others look for it.
 */
package se.vibes.fuzznet;

import android.content.ContentProvider;
import android.content.ContentProviderClient;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.pm.ResolveInfo;
import android.database.Cursor;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import android.os.Process;
import android.os.RemoteException;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public abstract class FuzznetHere extends ContentProvider {
	public static final String HERE = "se.vibes.fuzznet.HERE";

	/* THE NODE'S LOCAL SOCKET, with the node started and answering: this is
	 * called in an app the system may have started for it a moment ago, on a
	 * binder thread, which may wait. NULL where it would not start. */
	protected abstract String socket();

	/* THIS PERSON'S OTHER APPS on this phone, by what reaches each. */
	private static List<Uri> others(Context context) {
		final PackageManager pm = context.getPackageManager();
		final List<Uri> out = new ArrayList<>();

		for (ResolveInfo found : pm.queryIntentContentProviders(new Intent(HERE), 0)) {
			final ProviderInfo other = found.providerInfo;

			if (other != null && !other.packageName.equals(context.getPackageName())
			    && pm.checkSignatures(context.getPackageName(), other.packageName) == PackageManager.SIGNATURE_MATCH)
				out.add(Uri.parse("content://" + other.authority.split(";")[0]));
		}
		return out;
	}

	/* THE NODE AT `socket`, JUST STARTED FOR THE FIRST TIME, joined to this
	 * phone's other app of the same person's: true once it has, false where
	 * there is none to join and it stays an estate of its own. Nothing is to be
	 * written to it before this returns: what a node writes before it joins is
	 * the estate's it leaves. Not on the main thread: it waits for the other
	 * app's node to start, and for the joining, half a minute at most. */
	public static boolean join(Context context, String socket) throws IOException, InterruptedException {
		final String code = code(context);

		if (code == null || !ask(socket, "add join " + code).startsWith("ok"))
			return false;
		for (int i = 0; i < 300; i++) {
			Thread.sleep(100);
			try {
				if (ask(socket, "get join").equals("ok idle")
				    && !ask(socket, "get setting host host/machine").equals("ok absent"))
					return true;
			} catch (IOException again) {
				/* Starting again in place, as a node that joined does. */
			}
		}
		return false;
	}

	/* THE OTHERS KEPT AWAKE, their nodes started, until `close`. Not on the
	 * main thread. */
	public static Closeable hold(Context context) {
		final List<ContentProviderClient> held = new ArrayList<>();

		for (Uri other : others(context)) {
			final ContentProviderClient c = context.getContentResolver().acquireUnstableContentProviderClient(other);

			if (c == null)
				continue;
			held.add(c);
			try {
				c.call("wake", null, null);
			} catch (RemoteException | RuntimeException gone) {
				/* Removed or stopped as it was asked. */
			}
		}
		return () -> {
			for (ContentProviderClient c : held)
				c.close();
		};
	}

	/* A CODE of one of them, or null. */
	private static String code(Context context) {
		for (Uri other : others(context)) {
			try {
				final Bundle got = context.getContentResolver().call(other, "code", null, null);
				final String code = got == null ? null : got.getString("code");

				if (code != null && code.startsWith("FZI1:"))
					return code;
			} catch (RuntimeException gone) {
				/* Removed, or stopped, as it was asked: the next. */
			}
		}
		return null;
	}

	/* ONE LINE ASKED of a node at `path`, its answer without the newline. */
	public static String ask(String path, String line) throws IOException {
		final LocalSocket s = new LocalSocket(LocalSocket.SOCKET_STREAM);

		try {
			final ByteArrayOutputStream reply = new ByteArrayOutputStream();
			int c;

			s.connect(new LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM));
			s.setSoTimeout(8000);
			s.getOutputStream().write((line + "\n").getBytes(StandardCharsets.UTF_8));
			final InputStream in = new BufferedInputStream(s.getInputStream());

			while ((c = in.read()) >= 0 && c != '\n')
				reply.write(c);
			return reply.toString("UTF-8");
		} finally {
			s.close();
		}
	}

	@Override
	public Bundle call(String method, String arg, Bundle extras) {
		final Bundle out = new Bundle();

		final PackageManager pm = getContext().getPackageManager();
		final String[] callers = pm.getPackagesForUid(Binder.getCallingUid());

		if (callers == null || callers.length == 0
		    || pm.checkSignatures(Process.myUid(), Binder.getCallingUid()) != PackageManager.SIGNATURE_MATCH)
			throw new SecurityException("not another app of this person's");
		try {
			final String path = socket();

			if (path == null || !"code".equals(method))
				return out;
			/* BOTH NAMED, so that one installed again takes the place of the
			 * one that was removed, whose key went with its storage. */
			ask(path, "set setting host host/program " + getContext().getPackageName());
			final String got = ask(path, "add invite here as " + callers[0]);

			if (got.startsWith("ok FZI1:"))
				out.putString("code", got.substring(3));
		} catch (IOException e) {
			/* No code: the asker makes an estate of its own. */
		}
		return out;
	}

	@Override public boolean onCreate() { return true; }
	@Override public Cursor query(Uri u, String[] p, String s, String[] a, String o) { return null; }
	@Override public String getType(Uri u) { return null; }
	@Override public Uri insert(Uri u, ContentValues v) { return null; }
	@Override public int delete(Uri u, String s, String[] a) { return 0; }
	@Override public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }
}
