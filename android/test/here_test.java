/*
 * WHO FuzznetHere TAKES FOR THIS PERSON'S, run on a desktop JVM against the
 * stand-ins under stub/ (project.md sec 2003). Each app has a key of its own,
 * so another of ours is known by the certificate its manifest names; a
 * stranger's, and one not named, is passed over and logged with its digest.
 */
package se.vibes.fuzznet;

import android.content.Context;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import android.os.Process;
import android.util.Log;

import java.nio.charset.StandardCharsets;
import java.util.List;

final class here_test {
	private static int failed = 0;
	private static int passed = 0;

	private static void expect(boolean ok, String what) {
		if (ok) {
			passed++;
		} else {
			failed++;
			System.out.println("FAIL: " + what);
		}
	}

	private static byte[] certificate(String who) {
		return ("certificate of " + who).getBytes(StandardCharsets.UTF_8);
	}

	/* As keytool prints it: upper case, colons between the bytes. */
	private static String colons(byte[] d) {
		final StringBuilder out = new StringBuilder();

		for (int i = 0; i < d.length; i++)
			out.append(i == 0 ? "" : ":").append(String.format("%02X", d[i] & 0xff));
		return out.toString();
	}

	/* As apksigner prints it: lower case, no colons. */
	private static String plain(byte[] d) {
		final StringBuilder out = new StringBuilder();

		for (byte b : d)
			out.append(String.format("%02x", b & 0xff));
		return out.toString();
	}

	private static Bundle signers(String text) {
		final Bundle b = new Bundle();

		b.putString(FuzznetHere.SIGNERS, text);
		return b;
	}

	private static boolean logged(String level, String... words) {
		for (String line : Log.lines) {
			boolean all = line.startsWith(level + " ");

			for (String w : words)
				all &= line.contains(w);
			if (all)
				return true;
		}
		return false;
	}

	private static final class here extends FuzznetHere {
		@Override protected String socket() { return null; }
	}

	/* What the provider of `self` does when the app of `caller` asks it. */
	private static String asked(PackageManager pm, String self, int self_uid, int caller_uid) {
		final here h = new here();

		h.attachInfo(new Context(self, pm), new ProviderInfo());
		Process.my_uid = self_uid;
		Binder.calling_uid = caller_uid;
		try {
			h.call("code", null, null);
			return "answered";
		} catch (SecurityException refused) {
			return "refused";
		}
	}

	public static void main(String[] args) {
		final byte[] pickles = PackageManager.sha256(certificate("fuzzypickles"));
		final byte[] snurra = PackageManager.sha256(certificate("snurra"));

		/* TWO OF THE PERSON'S APPS, each with its own key, each naming the
		 * other's: one known to the other, both ways. */
		{
			final PackageManager pm = new PackageManager();

			Log.lines.clear();
			pm.install("se.vibes.fuzzypickles", 10100, certificate("fuzzypickles"),
			           signers(colons(snurra)), "se.vibes.fuzzypickles.fuzznet");
			pm.install("se.vibes.snurra", 10101, certificate("snurra"),
			           signers(plain(pickles)), "se.vibes.snurra.fuzznet;other");
			final List<Uri> found = FuzznetHere.others(new Context("se.vibes.fuzzypickles", pm));

			expect(found.size() == 1 && found.get(0).toString().equals("content://se.vibes.snurra.fuzznet"),
			       "an app of another key, named with colons, is this person's: " + found);
			expect(FuzznetHere.others(new Context("se.vibes.snurra", pm)).size() == 1,
			       "and one named as apksigner prints it, the other way");
			expect(asked(pm, "se.vibes.snurra", 10101, 10100).equals("answered"),
			       "the provider answers an app whose key it names");
			expect(asked(pm, "se.vibes.fuzzypickles", 10100, 10101).equals("answered"),
			       "and the other way");
			expect(Log.lines.isEmpty(), "nothing is logged when all is as it should be: " + Log.lines);
		}

		/* A STRANGER's app offering the same: passed over and refused, the log
		 * naming its package and the digest that would let it in. */
		{
			final PackageManager pm = new PackageManager();
			final byte[] stranger = PackageManager.sha256(certificate("stranger"));

			Log.lines.clear();
			pm.install("se.vibes.fuzzypickles", 10100, certificate("fuzzypickles"),
			           signers(colons(snurra)), "se.vibes.fuzzypickles.fuzznet");
			pm.install("org.stranger", 10102, certificate("stranger"), null, "org.stranger.fuzznet");
			expect(FuzznetHere.others(new Context("se.vibes.fuzzypickles", pm)).isEmpty(),
			       "a stranger's app is not this person's");
			expect(logged("W", "passed over org.stranger", colons(stranger), FuzznetHere.SIGNERS),
			       "and the log names it and its digest: " + Log.lines);
			expect(asked(pm, "se.vibes.fuzzypickles", 10100, 10102).equals("refused"),
			       "the provider refuses a stranger asking");
			expect(logged("W", "refused 'code' to org.stranger", colons(stranger)),
			       "and the log names who asked and its digest: " + Log.lines);
		}

		/* NAMED BY ONE SIDE ONLY: the side that does not name it refuses. */
		{
			final PackageManager pm = new PackageManager();

			Log.lines.clear();
			pm.install("se.vibes.fuzzypickles", 10100, certificate("fuzzypickles"),
			           signers(colons(snurra)), "se.vibes.fuzzypickles.fuzznet");
			pm.install("se.vibes.snurra", 10101, certificate("snurra"), null, "se.vibes.snurra.fuzznet");
			expect(FuzznetHere.others(new Context("se.vibes.snurra", pm)).isEmpty(),
			       "an app that names nobody takes no other key for its person's");
			expect(asked(pm, "se.vibes.snurra", 10101, 10100).equals("refused"),
			       "nor answers one");
		}

		/* THE SAME KEY, with no list: as before the list, one person's. */
		{
			final PackageManager pm = new PackageManager();

			Log.lines.clear();
			pm.install("se.vibes.a", 10100, certificate("one key"), null, "se.vibes.a.fuzznet");
			pm.install("se.vibes.b", 10101, certificate("one key"), null, "se.vibes.b.fuzznet");
			expect(FuzznetHere.others(new Context("se.vibes.a", pm)).size() == 1,
			       "an app of the same key is this person's without a list");
			expect(asked(pm, "se.vibes.b", 10101, 10100).equals("answered"),
			       "and is answered");
		}

		/* WHAT THE LIST MAY HOLD: several, by space or comma; a word that is
		 * not a SHA-256 is left out and logged; a number names nobody. */
		{
			final PackageManager pm = new PackageManager();

			Log.lines.clear();
			pm.install("se.vibes.a", 10100, certificate("a"),
			           signers("zz:11, " + colons(snurra).substring(3) + "  " + plain(snurra)), null);
			final List<byte[]> got = FuzznetHere.signers(new Context("se.vibes.a", pm));

			expect(got.size() == 1 && java.util.Arrays.equals(got.get(0), snurra),
			       "one of three words is a SHA-256: " + got.size());
			expect(logged("E", "'zz:11'") && logged("E", colons(snurra).substring(3)),
			       "both others are logged: " + Log.lines);

			final Bundle number = new Bundle();

			Log.lines.clear();
			number.putFloat(FuzznetHere.SIGNERS, 1.5e30f);
			pm.install("se.vibes.b", 10101, certificate("b"), number, null);
			expect(FuzznetHere.signers(new Context("se.vibes.b", pm)).isEmpty()
			       && logged("E", "read as a number"),
			       "a digest the build read as a number names nobody, and says so: " + Log.lines);
		}

		System.out.println("here_test: " + passed + " passed, " + failed + " failed");
		System.exit(failed == 0 && passed > 0 ? 0 : 1);
	}
}
