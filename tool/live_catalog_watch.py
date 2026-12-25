#!/usr/bin/env python3
"""The change journal's watcher kept by the node, and versions kept as deltas: sec 2083.

    python3 tool/live_catalog_watch.py FUZZNETD FUZZNET

One host, A. A tree is scanned into a store (`fuzznet catalog-scan`, sec 2049), and:

    a  `catalog/watch/src` set on A to `STORE ROOT`: the node begins a watcher of the tree,
       and `catalog-watches` (the binary leg) and `list catalog-watch` (the text leg) say it
       is watching, by inotify as a user who is not root
    b  the first scan the watcher hears for walks and leaves its cut, the next stats what that
       walk opened; a file changed, the scan after reads by the journal, stat()ing a few paths,
       and its version is kept as a delta on the one before; `catalog-list` says so and lists
       the file's new size
    c  the watcher killed: the node begins it again, `catalog-watches` counting two starts, and
       the scan after reads by the journal again once it has walked for the new watcher
    d  `catalog-diff` between the whole first version and the delta says the file changed and
       nothing else; the delta restored is the tree, as Python's os.lstat reads it
    e  a setting that is no STORE ROOT listed as not followed, and gone when removed; the
       setting removed: the watcher stops, its journal and socket go, and the node lists none
    f  the setting again, the node killed by SIGKILL: its watcher does not outlive it

At master it fails at once: `fuzznet: no command catalog-watches`.

BOUNDED FROM INSIDE: one deadline over the whole run, the daemon gone with this script, each
command under a timeout, each watcher pid this script saw killed on the way out; the scratch
tree is removed whole. Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 300.0


def alive(pid):
	"""Whether `pid` is a process that has not ended (a zombie has ended)."""
	try:
		with open("/proc/%d/stat" % pid) as f:
			return f.read().rsplit(")", 1)[1].split()[0] != "Z"
	except (OSError, IndexError):
		return False


def main(argv):
	if len(argv) != 3:
		print("usage: live_catalog_watch.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	seen_pids = set()
	old_umask = os.umask(0o022)
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		home, sock = os.path.join(scratch, "a"), os.path.join(sock_dir, "a")
		src, store = os.path.join(scratch, "src"), os.path.join(scratch, "store")
		a = None

		def said(line):
			return ask(sock, line).strip()

		def until(what, test, within=60.0, every=0.25):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(every)

		def cli(*args, within=120.0):
			env = dict(os.environ)
			env["FUZZNET_NODE_SOCKET"] = sock
			return subprocess.run([fuzznet] + list(args), capture_output=True, text=True, timeout=within, env=env)

		def watches():
			r = cli("catalog-watches")
			if r.returncode:
				raise failed("catalog-watches answered %d: %s" % (r.returncode, (r.stderr or r.stdout)[-300:]))
			return [l for l in r.stdout.splitlines() if l.strip()]

		def watcher():
			"""The one watcher's line, its pid and its starts; None while there is none."""
			rows = watches()
			if len(rows) != 1:
				return None
			m = re.search(r"pid (\d+), begun (\d+) times", rows[0])
			pid = int(m.group(1)) if m else 0
			if pid:
				seen_pids.add(pid)
			return rows[0], pid, int(re.search(r"begun (\d+) times", rows[0]).group(1))

		def scan():
			r = cli("catalog-scan", "--store", store, src, within=120.0)
			if r.returncode:
				raise failed("catalog-scan answered %d: %s" % (r.returncode, (r.stderr or r.stdout)[-300:]))
			return r.stdout

		def put(rel, text):
			with open(os.path.join(src, rel), "w") as f:
				f.write(text)

		try:
			os.environ["FZN_MACHINE_ID"] = "catalog-watch-a"
			os.mkdir(home)
			os.mkdir(src)
			os.mkdir(os.path.join(src, "sub"))
			for i in range(40):
				put("sub/f%02d" % i, "file %d\n" % i)
			put("top", "top\n")
			command(run, ["--fuzznet-dir=" + home, "--new-root"], None)
			a = daemon(run, "a", home, sock)
			out = scan()
			if "version 1 of" not in out:
				raise failed("a: the first scan wrote no version 1: %r" % out[-300:])

			# a. The setting, and the node's watcher.
			if said("set setting host catalog/watch/src %s %s" % (store, src)) != "ok":
				raise failed("a: catalog/watch/src would not be set")
			until("a: the node never said its watcher of the tree was watching",
			      lambda: watcher() and " watching by inotify" in watcher()[0], 60.0)
			text = said("list catalog-watch")
			if not text.startswith("ok 1") or " watching inotify " not in text or src not in text:
				raise failed("a: list catalog-watch did not say the watcher: %r" % text[:300])
			first_pid = watcher()[1]
			print("  a: watching by inotify, pid %d: %s" % (first_pid, watcher()[0]))

			# b. A scan by the journal, kept as a delta.
			out = scan()
			if "walked the whole tree" not in out:
				raise failed("b: the first scan the watcher heard for did not walk: %r" % out[-300:])
			scan()  # the walk's own opens, stat()ed once (sec 2072)
			put("top", "top, longer now\n")
			out = scan()
			m = re.search(r"read by the journal: (\d+) paths marked, (\d+) stat\(\)ed", out)
			if not m or int(m.group(2)) > 5:
				raise failed("b: a change was not read by the node's watcher's journal: %r" % out[-300:])
			v = re.search(r"version (\d+) of", out)
			if not v or "kept as what changed since version" not in out:
				raise failed("b: the version was not kept as a delta: %r" % out[-300:])
			delta = int(v.group(1))
			listed = cli("catalog-list", "--store", store)
			row = [l for l in listed.stdout.splitlines() if l.startswith("%d " % delta)]
			if listed.returncode or not row or ("kept as what changed since %d" % (delta - 1)) not in row[0]:
				raise failed("b: catalog-list did not say the delta: %r" % listed.stdout[-400:])
			one = cli("catalog-list", "--store", store, "top")
			size = os.lstat(os.path.join(src, "top")).st_size
			got = re.search(r"size\s+(\d+)", one.stdout)
			if one.returncode or not got or int(got.group(1)) != size:
				raise failed("b: catalog-list of the delta did not give top's new size %d: %r" % (size, one.stdout[-300:]))
			print("  b: %s paths stat()ed by the journal; %s" % (m.group(2), row[0]))

			# c. The watcher killed, and begun again by the node.
			os.kill(first_pid, signal.SIGKILL)
			until("c: the node did not begin its watcher again",
			      lambda: watcher() and watcher()[2] == 2 and " watching by inotify" in watcher()[0], 30.0)
			second_pid = watcher()[1]
			if second_pid == first_pid:
				raise failed("c: the watcher begun again has the killed one's pid")
			out = scan()
			if "walked the whole tree" not in out:
				raise failed("c: the first scan after the watcher was begun again did not walk: %r" % out[-300:])
			scan()
			put("sub/f07", "file 7, changed\n")
			out = scan()
			if "read by the journal" not in out:
				raise failed("c: the watcher begun again kept no journal: %r" % out[-300:])
			print("  c: begun again as pid %d, the scan after reads by the journal" % second_pid)

			# d. The delta read whole: a diff and a restore.
			diff = cli("catalog-diff", "--store", store, "1", str(delta))
			lines = [l for l in diff.stdout.splitlines() if l.strip()]
			if diff.returncode or not any("top" in l for l in lines) or any("sub/f" in l for l in lines):
				raise failed("d: catalog-diff 1 %d did not say top and nothing under sub: %r" % (delta, diff.stdout[-400:]))
			target = os.path.join(scratch, "back")
			r = cli("catalog-restore", "--store", store, "--at", str(delta), target)
			if r.returncode:
				raise failed("d: the delta would not restore: %s" % (r.stderr or r.stdout)[-300:])
			with open(os.path.join(target, "top")) as f:
				if f.read() != "top, longer now\n":
					raise failed("d: the delta restored did not have top's new bytes")
			with open(os.path.join(target, "sub", "f07")) as f:
				if f.read() != "file 7\n":
					raise failed("d: the delta restored had a later version's bytes")
			for rel in ("top", "sub", "sub/f00", "sub/f39"):
				x, y = os.lstat(os.path.join(src, rel)), os.lstat(os.path.join(target, rel))
				if (x.st_mode, int(x.st_mtime)) != (y.st_mode, int(y.st_mtime)) and rel != "top":
					raise failed("d: %s restored is not as it was: %r %r" % (rel, x, y))
			print("  d: catalog-diff 1 %d: %d line(s); the delta restored" % (delta, len(lines)))

			# e. A setting that is no STORE ROOT listed as not followed; then the
			# setting removed: the watcher stops and leaves nothing.
			if said("set setting host catalog/watch/odd nopath") != "ok":
				raise failed("e: catalog/watch/odd would not be set")
			until("e: a setting that is no STORE ROOT was not listed as not followed",
			      lambda: any(l.startswith("odd ") and "not followed" in l for l in watches()), 30.0)
			if said("remove setting host catalog/watch/odd") != "ok":
				raise failed("e: catalog/watch/odd would not be removed")
			until("e: a setting removed was still listed", lambda: len(watches()) == 1, 30.0)
			# The setting removed: the watcher stops and leaves nothing.
			if said("remove setting host catalog/watch/src") != "ok":
				raise failed("e: catalog/watch/src would not be removed")
			until("e: the node still listed a watcher after its setting went", lambda: watches() == [], 30.0)
			until("e: the watcher outlived its setting", lambda: not alive(second_pid), 10.0)
			left = [n for n in ("journal", "watch.sock") if os.path.exists(os.path.join(store, n))]
			if left:
				raise failed("e: the watcher stopped and left %r in the store" % left)
			print("  e: the setting removed, the watcher stopped and left no journal")

			# f. The node killed: its watcher does not outlive it.
			if said("set setting host catalog/watch/src %s %s" % (store, src)) != "ok":
				raise failed("f: catalog/watch/src would not be set again")
			until("f: the node never began a watcher again", lambda: watcher() and watcher()[1] > 0, 30.0)
			third_pid = watcher()[1]
			os.kill(a.proc.pid, signal.SIGKILL)
			a.proc.wait(timeout=10)
			until("f: the watcher outlived its node", lambda: not alive(third_pid), 10.0)
			print("  f: the node killed, its watcher pid %d ended with it" % third_pid)
		except failed as e:
			print("livecheck: catalog watch FAILED: %s" % e)
			if a is not None:
				print(a.stderr()[-1500:])
			return 1
		finally:
			for pid in seen_pids:
				if alive(pid):
					try:
						os.kill(pid, signal.SIGKILL)
					except OSError:
						pass
			for d in run.started:
				try:
					d.stop()
				except Exception:  # noqa: BLE001
					pass
			if a is not None:
				try:
					a.stop()
				except Exception:  # noqa: BLE001
					pass
			os.umask(old_umask)
	print("livecheck: catalog watch ok")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
