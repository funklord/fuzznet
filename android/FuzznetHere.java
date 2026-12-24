/*
 * ONE PERSON'S APPS ON ONE PHONE ARE ONE ESTATE, project.md sec 1758.
 *
 * Android gives each app a unix user and a store of its own, so two of one
 * person's cannot share fuzznet's as two programs do on a desktop. Each runs a
 * node of its own instead, and the second joins the first at its first start by
 * a code from `add invite here`, with the same standing: whichever app is
 * removed, the other carries on. This file is the whole of what Android adds.
 *
 * WHO MAY ASK: an app signed with a key this one names, or with its own key,
 * which the system vouches for on both sides -- the one asked looks at its
 * caller, and the one asking looks only at providers signed so. Any app may
 * declare the same action; a stranger's is passed over, or a person's data
 * would be joined to the stranger's estate. NOT BY A PERMISSION of level
 * `signature`, which would say the same in the manifest: two apps of different
 * keys declaring one permission cannot both be installed, so a stranger's app
 * could keep these out of a phone (measured, sec 1758).
 *
 * THE KEYS ARE NAMED because every app has a key of its own (the holder,
 * 2026-12-19), so two of one person's apps never have the same: each app names
 * the certificates of the others, by their SHA-256, and both must, since each
 * side judges the other. One passed over is logged with its package and the
 * digest to add (sec 2003).
 *
 * A consumer copies this file, subclasses it with how to start its node, and
 * declares in its manifest, PACKAGE its application id:
 *
 *   <queries><intent><action android:name="se.vibes.fuzznet.HERE"/></intent></queries>
 *   <provider android:name=".Here" android:authorities="PACKAGE.fuzznet" android:exported="true">
 *     <intent-filter><action android:name="se.vibes.fuzznet.HERE"/></intent-filter>
 *   </provider>
 *
 * and inside <application>, the signing certificates of the person's other
 * apps, each as `apksigner verify --print-certs` or `keytool -list -v` prints
 * its SHA-256, colons between the bytes or none, separated by spaces or commas:
 *
 *   <meta-data android:name="se.vibes.fuzznet.SIGNERS" android:value="AB:CD:... 01:23:..."/>
 *
 * (with colons, or more than one, so that the build cannot read it as a
 * number), and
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
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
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
import android.util.Log;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;

public abstract class FuzznetHere extends ContentProvider {
	public static final String HERE = "se.vibes.fuzznet.HERE";
	/* The manifest's meta-data naming the other apps' signers. */
	public static final String SIGNERS = "se.vibes.fuzznet.SIGNERS";
	private static final String TAG = "fuzznet";

	/* THE NODE'S LOCAL SOCKET, with the node started and answering: this is
	 * called in an app the system may have started for it a moment ago, on a
	 * binder thread, which may wait. NULL where it would not start. */
	protected abstract String socket();

	/* THIS PERSON'S OTHER APPS on this phone, by what reaches each. */
	static List<Uri> others(Context context) {
		final PackageManager pm = context.getPackageManager();
		final List<Uri> out = new ArrayList<>();
		final List<byte[]> signers = signers(context);

		for (ResolveInfo found : pm.queryIntentContentProviders(new Intent(HERE), 0)) {
			final ProviderInfo other = found.providerInfo;

			if (other == null || other.packageName.equals(context.getPackageName()))
				continue;
			if (ours(pm, context.getPackageName(), other.packageName, signers))
				out.add(Uri.parse("content://" + other.authority.split(";")[0]));
			else
				Log.w(TAG, "passed over " + other.packageName + ", which offers to join this"
				      + " phone's apps: signed by " + digests(pm, other.packageName) + ", not this"
				      + " app's key and not among the " + signers.size() + " in its " + SIGNERS);
		}
		return out;
	}

	/* WHETHER `other` IS SIGNED as this person's apps are: by this app's own
	 * key, or by one its manifest names. */
	private static boolean ours(PackageManager pm, String self, String other, List<byte[]> signers) {
		if (pm.checkSignatures(self, other) == PackageManager.SIGNATURE_MATCH)
			return true;
		for (byte[] d : signers)
			if (pm.hasSigningCertificate(other, d, PackageManager.CERT_INPUT_SHA256))
				return true;
		return false;
	}

	/* The same of an app asking, by its uid. */
	private static boolean ours(PackageManager pm, int self, int other, List<byte[]> signers) {
		if (pm.checkSignatures(self, other) == PackageManager.SIGNATURE_MATCH)
			return true;
		for (byte[] d : signers)
			if (pm.hasSigningCertificate(other, d, PackageManager.CERT_INPUT_SHA256))
				return true;
		return false;
	}

	/* THE SIGNERS THIS APP'S MANIFEST NAMES, each 32 bytes. An entry that is
	 * not a SHA-256 in hex is logged and left out. */
	static List<byte[]> signers(Context context) {
		final List<byte[]> out = new ArrayList<>();
		final String given;

		try {
			final ApplicationInfo self = context.getPackageManager()
				.getApplicationInfo(context.getPackageName(), PackageManager.GET_META_DATA);

			if (self.metaData == null || !self.metaData.containsKey(SIGNERS))
				return out;
			given = self.metaData.getString(SIGNERS);
		} catch (PackageManager.NameNotFoundException gone) {
			Log.e(TAG, "this app's own manifest could not be read for " + SIGNERS + ": " + gone);
			return out;
		}
		if (given == null) {
			Log.e(TAG, SIGNERS + " was read as a number, not text, and names nobody:"
			      + " write each digest with colons between its bytes");
			return out;
		}
		for (String word : given.split("[\\s,]+")) {
			if (word.isEmpty())
				continue;
			final byte[] d = hex(word.replace(":", ""));

			if (d == null || d.length != 32)
				Log.e(TAG, "left out of " + SIGNERS + ": '" + word + "' is not a SHA-256 in hex");
			else
				out.add(d);
		}
		return out;
	}

	private static byte[] hex(String s) {
		if (s.length() % 2 != 0)
			return null;
		final byte[] out = new byte[s.length() / 2];

		for (int i = 0; i < out.length; i++) {
			final int hi = Character.digit(s.charAt(2 * i), 16);
			final int lo = Character.digit(s.charAt(2 * i + 1), 16);

			if (hi < 0 || lo < 0)
				return null;
			out[i] = (byte)(hi << 4 | lo);
		}
		return out;
	}

	/* WHAT `name` IS SIGNED BY, as the SHA-256 to name in SIGNERS, for a log. */
	private static String digests(PackageManager pm, String name) {
		final StringBuilder out = new StringBuilder();

		try {
			final PackageInfo info = pm.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES);
			final android.content.pm.Signature[] signed = info.signingInfo == null ? null
				: info.signingInfo.hasMultipleSigners() ? info.signingInfo.getApkContentsSigners()
				: info.signingInfo.getSigningCertificateHistory();

			if (signed == null || signed.length == 0)
				return "no certificate the system would say";
			for (android.content.pm.Signature s : signed) {
				final byte[] d = MessageDigest.getInstance("SHA-256").digest(s.toByteArray());

				if (out.length() > 0)
					out.append(", ");
				for (int i = 0; i < d.length; i++)
					out.append(i == 0 ? "" : ":").append(String.format("%02X", d[i] & 0xff));
			}
			return out.toString();
		} catch (PackageManager.NameNotFoundException | NoSuchAlgorithmException e) {
			return "a certificate that could not be read (" + e + ")";
		}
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

		if (callers == null || callers.length == 0)
			throw new SecurityException("not another app of this person's");
		final List<byte[]> signers = signers(getContext());

		if (!ours(pm, Process.myUid(), Binder.getCallingUid(), signers)) {
			final StringBuilder who = new StringBuilder();

			for (String c : callers)
				who.append(who.length() == 0 ? "" : "; ").append(c).append(", signed by ").append(digests(pm, c));
			Log.w(TAG, "refused '" + method + "' to " + who + ": not this app's key and not among the "
			      + signers.size() + " in its " + SIGNERS);
			throw new SecurityException("not another app of this person's");
		}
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
