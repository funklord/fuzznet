/* A stand-in for Android's class; see ../ContentProvider.java. A phone's
 * installed apps, each by its package, uid, signing certificate, manifest
 * meta-data and the provider it offers, answering as Android documents. */
package android.content.pm;

import android.content.Intent;
import android.os.Bundle;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class PackageManager {
	public static final int SIGNATURE_MATCH = 0;
	public static final int SIGNATURE_NO_MATCH = -3;
	public static final int SIGNATURE_UNKNOWN_PACKAGE = -4;
	public static final int CERT_INPUT_RAW_X509 = 0;
	public static final int CERT_INPUT_SHA256 = 1;
	public static final int GET_META_DATA = 0x00000080;
	public static final int GET_SIGNING_CERTIFICATES = 0x08000000;

	public static class NameNotFoundException extends Exception {
		private static final long serialVersionUID = 1L;

		public NameNotFoundException(String name) { super(name); }
	}

	private static final class app {
		int uid;
		byte[] certificate;
		Bundle meta;
		String authority;
	}

	private final Map<String, app> apps = new LinkedHashMap<>();

	/* An app installed, offering fuzznet's HERE where `authority` is not null. */
	public void install(String name, int uid, byte[] certificate, Bundle meta, String authority) {
		final app a = new app();

		a.uid = uid;
		a.certificate = certificate;
		a.meta = meta;
		a.authority = authority;
		apps.put(name, a);
	}

	private app find(String name) throws NameNotFoundException {
		final app a = apps.get(name);

		if (a == null)
			throw new NameNotFoundException(name);
		return a;
	}

	private String of_uid(int uid) {
		for (Map.Entry<String, app> e : apps.entrySet())
			if (e.getValue().uid == uid)
				return e.getKey();
		return null;
	}

	public List<ResolveInfo> queryIntentContentProviders(Intent intent, int flags) {
		final List<ResolveInfo> out = new ArrayList<>();

		for (Map.Entry<String, app> e : apps.entrySet()) {
			if (e.getValue().authority == null || !"se.vibes.fuzznet.HERE".equals(intent.action))
				continue;
			final ResolveInfo r = new ResolveInfo();

			r.providerInfo = new ProviderInfo();
			r.providerInfo.packageName = e.getKey();
			r.providerInfo.authority = e.getValue().authority;
			out.add(r);
		}
		return out;
	}

	public int checkSignatures(String a, String b) {
		final app x = apps.get(a), y = apps.get(b);

		if (x == null || y == null)
			return SIGNATURE_UNKNOWN_PACKAGE;
		return Arrays.equals(x.certificate, y.certificate) ? SIGNATURE_MATCH : SIGNATURE_NO_MATCH;
	}

	public int checkSignatures(int a, int b) {
		final String x = of_uid(a), y = of_uid(b);

		return x == null || y == null ? SIGNATURE_UNKNOWN_PACKAGE : checkSignatures(x, y);
	}

	public boolean hasSigningCertificate(String name, byte[] certificate, int type) {
		final app a = apps.get(name);

		if (type != CERT_INPUT_SHA256)
			throw new IllegalArgumentException("only CERT_INPUT_SHA256 is stood in for");
		return a != null && Arrays.equals(sha256(a.certificate), certificate);
	}

	public boolean hasSigningCertificate(int uid, byte[] certificate, int type) {
		final String name = of_uid(uid);

		return name != null && hasSigningCertificate(name, certificate, type);
	}

	public String[] getPackagesForUid(int uid) {
		final String name = of_uid(uid);

		return name == null ? null : new String[] { name };
	}

	public PackageInfo getPackageInfo(String name, int flags) throws NameNotFoundException {
		final app a = find(name);
		final PackageInfo out = new PackageInfo();

		if ((flags & GET_SIGNING_CERTIFICATES) != 0)
			out.signingInfo = new SigningInfo(new Signature[] { new Signature(a.certificate) });
		return out;
	}

	public ApplicationInfo getApplicationInfo(String name, int flags) throws NameNotFoundException {
		final app a = find(name);
		final ApplicationInfo out = new ApplicationInfo();

		if ((flags & GET_META_DATA) != 0)
			out.metaData = a.meta;
		return out;
	}

	public static byte[] sha256(byte[] b) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(b);
		} catch (java.security.NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}
}
