#!/usr/bin/env python3
"""Who android/FuzznetHere.java takes for one person's apps, sec 2003.

Two halves, both needed. The file is compiled against the real android.jar,
with every warning an error, so that what it calls is Android's API; and it
is compiled again against the stand-ins under android/test/stub and run, by
here_test, which installs apps of their own keys, naming each other or not,
and asks. A stand-in says what Android documents and nothing proves it does,
which is what the first half is for.

IT FAILS RATHER THAN SKIPS without javac or an android.jar, as androidcheck
does: a gate that skips reads as one that found nothing. ANDROID_JAR names
one; otherwise the newest platform under ANDROID_SDK_ROOT, or ~/Android/Sdk.

HOW IT STOPS: two compiles and one run, each under a timeout. The classes go
in a temporary directory this process makes and removes.
"""

import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = os.path.join(ROOT, "android", "FuzznetHere.java")
TEST = os.path.join(ROOT, "android", "test", "here_test.java")
STUB = os.path.join(ROOT, "android", "test", "stub")


def android_jar():
	given = os.environ.get("ANDROID_JAR")
	if given:
		return given
	sdk = os.environ.get("ANDROID_SDK_ROOT") or os.path.expanduser("~/Android/Sdk")
	found = glob.glob(os.path.join(sdk, "platforms", "android-*", "android.jar"))

	def level(path):
		m = re.search(r"android-(\d+)", path)
		return int(m.group(1)) if m else -1
	return max(found, key=level) if found else None


def run(argv, limit):
	try:
		return subprocess.run(argv, cwd=ROOT, timeout=limit).returncode
	except subprocess.TimeoutExpired:
		print("herecheck: %s took over %d s and was stopped" % (argv[0], limit))
		return 1


def main():
	if not shutil.which("javac") or not shutil.which("java"):
		print("herecheck: no javac or java, so FuzznetHere.java was not checked.")
		print("herecheck: install a JDK (default-jdk-headless).")
		return 1
	jar = android_jar()
	if not jar or not os.path.isfile(jar):
		print("herecheck: no android.jar found, so FuzznetHere.java was not "
		      "checked against Android.")
		print("herecheck: set ANDROID_JAR=/path/to/android.jar, or ANDROID_SDK_ROOT.")
		return 1
	stubs = sorted(glob.glob(os.path.join(STUB, "**", "*.java"), recursive=True))
	if not stubs:
		print("herecheck: no stand-ins under %s, so nothing could run." % STUB)
		return 1
	lint = ["javac", "-Xlint:all", "-Werror", "--release", "17"]
	with tempfile.TemporaryDirectory(prefix="herecheck-") as out:
		print("herecheck: FuzznetHere.java against %s" % jar, flush=True)
		if run(lint + ["-cp", jar, "-d", os.path.join(out, "jar"), HERE], 300):
			return 1
		if run(lint + ["-d", os.path.join(out, "stub")] + stubs + [HERE, TEST], 300):
			return 1
		return run(["java", "-cp", os.path.join(out, "stub"), "se.vibes.fuzznet.here_test"], 60)


if __name__ == "__main__":
	sys.exit(main())
