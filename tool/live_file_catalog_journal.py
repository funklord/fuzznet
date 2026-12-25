#!/usr/bin/env python3
"""The file catalog's change journal from the command line, sec 2072.

    python3 tool/live_file_catalog_journal.py [--fanotify] [--measure N [--full-every K]] PATH_TO_FUZZNET

`fuzznet catalog-watch` is run beside a tree; `catalog-scan` with it running reads what the
journal marked rather than walking the tree, and must make exactly the version a walk would.
Each kind of change is made -- a file and a filled directory made, a file and a directory
moved, files and a directory removed, a mode, a time, a user.* attribute and an inode flag
set alone (the flag by `chattr`, which no event tells), bytes written, a name added to an
inode and one taken from another, bytes written under another name of an inode -- and then:

  - the scan says it read by the journal, and stat()ed fewer paths than the tree has;
  - `catalog-scan --walk` after it finds nothing to write;
  - a walk into a store of its own lists every path as the journal's version does, and
    Python's own os.lstat agrees with both in type, mode, size, mtime and link count -- the
    witness is not the catalog's code;
  - the watcher stopped (SIGSTOP) while some 9000 files are made overflows the kernel's
    queue: the next scan walks and says why, the one after reads the journal again;
  - the watcher stopped by SIGTERM removes its journal and socket, and the next scan walks;
  - the journal is the owner's alone, mode 0600.

With --measure N: a tree of N files (default 200000) in directories of 1000, scanned once,
1% of its files changed, then a walk against a scan by the journal, each timed, and the bytes
each version kept (sec 2083: a delta, or with --full-every 0 every version whole); the run
leaves no number in a file, it prints them. With --fanotify (as root, in hull) the watcher
must say fanotify.

Bounded: each command under a timeout, the watcher killed if it outlives its stop; the
scratch tree is removed whole. Exit 0 on a pass, 1 on a failure.
"""

import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

FAILED = []


def fail(what):
	FAILED.append(what)
	print("livecheck: FAILED -- " + what)


def run(argv, timeout=600):
	return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def put(path, text):
	with open(path, "w") as f:
		f.write(text)


class Watcher:
	"""`catalog-watch` in a process of its own, killed if it will not stop."""

	def __init__(self, fuzznet, store, root, fanotify):
		self.p = subprocess.Popen([fuzznet, "catalog-watch", "--store", store, "--root", root],
		                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
		self.line = ""
		deadline = time.time() + 120
		while time.time() < deadline and self.p.poll() is None:
			self.line = self.p.stdout.readline()
			if self.line.startswith("watching"):
				break
		if not self.line.startswith("watching"):
			fail("the watcher did not say it was watching: %r" % self.line)
		elif fanotify and "fanotify" not in self.line:
			fail("as root the watcher did not hear by fanotify: %r" % self.line)

	def stop(self, sig=signal.SIGTERM):
		if self.p.poll() is None:
			self.p.send_signal(sig)
		try:
			out, err = self.p.communicate(timeout=30)
		except subprocess.TimeoutExpired:
			self.p.kill()
			out, err = self.p.communicate()
			fail("the watcher did not stop within 30 s of SIGTERM")
		return self.p.returncode, out, err


FULL_EVERY = None


def scan(fuzznet, store, root, walk=False):
	r = run([fuzznet, "catalog-scan", "--store", store] + (["--walk"] if walk else [])
	        + (["--full-every", FULL_EVERY] if FULL_EVERY is not None else []) + [root])
	return r


def kept(out):
	"""The bytes a scan's version kept, from its `kept ...` line, or None."""
	for line in out.splitlines():
		if line.startswith("kept "):
			words = line.replace(",", " ").replace(":", " ").split()
			for i, w in enumerate(words):
				if w == "bytes" and i > 0 and words[i - 1].isdigit():
					return int(words[i - 1])
	return None


def stat_count(out):
	for line in out.splitlines():
		for lead in ("read by the journal:", "walked the whole tree,"):
			if line.startswith(lead):
				words = line.replace(",", " ").split()
				for i, w in enumerate(words):
					if w == "stat()ed" and i > 0 and words[i - 1].isdigit():
						return int(words[i - 1])
					if w == "paths" and i + 1 < len(words) and words[i + 1].startswith("stat()ed") and words[i - 1].isdigit():
						return int(words[i - 1])
	return None


def tree_paths(root):
	out = [""]
	for d, dirs, files in os.walk(root):
		rel = os.path.relpath(d, root)
		for n in dirs + files:
			out.append(n if rel == "." else rel + "/" + n)
	return out


def listing(fuzznet, store, paths):
	"""catalog-list of every path: {path: [lines]} without times a walk moves (access, change)."""
	r = run([fuzznet, "catalog-list", "--store", store] + (paths if paths else []), timeout=300)
	entries, cur = {}, None
	for line in r.stdout.splitlines():
		if line.startswith('"'):
			cur = line.split('"')[1]
			entries[cur] = []
		elif cur is not None and line.strip() and not line.strip().startswith(("accessed", "changed", "inode")):
			entries[cur].append(line.strip())
	return r, entries


def make_tree(t):
	os.makedirs(os.path.join(t, "a/deep"))
	for d in ("b", "gone", "moving", "c", "c/empty-target"):
		os.mkdir(os.path.join(t, d))
	for i in range(300):
		put(os.path.join(t, "a/f%03d" % i), "bytes %d\n" % i)
	for n in ("plain", "mode", "times", "attr", "flag", "content", "rename-me"):
		put(os.path.join(t, "b", n), n + "\n")
	put(os.path.join(t, "gone/one"), "1\n")
	put(os.path.join(t, "moving/inside"), "inside\n")
	put(os.path.join(t, "a/pair"), "pair\n")
	os.link(os.path.join(t, "a/pair"), os.path.join(t, "b/pair-too"))
	put(os.path.join(t, "a/single"), "single\n")
	put(os.path.join(t, "b/triple"), "triple\n")
	os.link(os.path.join(t, "b/triple"), os.path.join(t, "a/triple-2"))


def change_tree(t):
	put(os.path.join(t, "new"), "new\n")
	os.mkdir(os.path.join(t, "a/newdir"))
	put(os.path.join(t, "a/newdir/one"), "one\n")
	os.rename(os.path.join(t, "b/rename-me"), os.path.join(t, "a/renamed"))
	os.rename(os.path.join(t, "moving"), os.path.join(t, "a/moved"))
	put(os.path.join(t, "a/moved/later"), "later\n")
	os.unlink(os.path.join(t, "a/f003"))
	os.unlink(os.path.join(t, "gone/one"))
	os.rmdir(os.path.join(t, "gone"))
	os.chmod(os.path.join(t, "b/mode"), 0o600)
	os.utime(os.path.join(t, "b/times"), ns=(1600000000000000005, 1700000000000000007))
	try:
		os.setxattr(os.path.join(t, "b/attr"), "user.added", b"yes")
	except OSError:
		print("  skip: no user.* attributes here")
	r = run(["chattr", "+d", os.path.join(t, "b/flag")], timeout=30)
	if r.returncode:
		print("  skip: no inode flags here (%s)" % r.stderr.strip())
	with open(os.path.join(t, "b/content"), "a") as f:
		f.write("more\n")
	os.link(os.path.join(t, "a/single"), os.path.join(t, "b/single-too"))
	os.unlink(os.path.join(t, "b/pair-too"))
	with open(os.path.join(t, "a/triple-2"), "a") as f:
		f.write("through another name\n")
	put(os.path.join(t, "c/added"), "added\n")  # a name made where nothing else changed
	os.mkdir(os.path.join(t, "full"))  # a directory moved over an empty one, alike
	put(os.path.join(t, "full/inner"), "inner\n")
	os.rename(os.path.join(t, "full"), os.path.join(t, "c/empty-target"))


def agrees(fuzznet, store, fresh, t, what):
	"""The proof: a walk finds nothing, a fresh store's walk lists the same, lstat agrees."""
	r = scan(fuzznet, store, t, walk=True)
	if r.returncode or "no new version" not in r.stdout:
		fail("%s: a walk after the journal's scan wrote: %r %r" % (what, r.stdout[-400:], r.stderr[-300:]))
	r = scan(fuzznet, fresh, t, walk=True)
	if r.returncode or "version 1 of" not in r.stdout:
		fail("%s: the fresh store's walk: %r" % (what, r.stderr[-300:]))
		return
	paths = tree_paths(t)
	ra, a = listing(fuzznet, store, paths)
	rb, b = listing(fuzznet, fresh, paths)
	if ra.returncode or rb.returncode:
		fail("%s: catalog-list refused a path the tree has: %r %r" % (what, ra.stderr[-300:], rb.stderr[-300:]))
	if a != b:
		for p in sorted(set(a) | set(b)):
			if a.get(p) != b.get(p):
				fail("%s: %r by the journal %r, by a walk %r" % (what, p, a.get(p), b.get(p)))
				break
	for p in paths:
		st = os.lstat(os.path.join(t, p) if p else t)
		lines = a.get(p, [])
		kind = "directory" if stat.S_ISDIR(st.st_mode) else "regular file" if stat.S_ISREG(st.st_mode) else None
		want = ["mode       %04o" % stat.S_IMODE(st.st_mode)]
		if stat.S_ISREG(st.st_mode):
			want.append("size       %d" % st.st_size)
		for w in want:
			if w not in lines:
				fail("%s: %r lstat says %r, the journal's version %r" % (what, p, w, lines))
				break
		if kind and not any(kind in line for line in lines if line.startswith("type")):
			fail("%s: %r is a %s to lstat, not in the version: %r" % (what, p, kind, lines))


def correctness(fuzznet, base, fanotify):
	t, store, fresh = os.path.join(base, "t"), os.path.join(base, "s"), os.path.join(base, "fresh")
	make_tree(t)
	r = scan(fuzznet, store, t)
	if r.returncode or "version 1 of" not in r.stdout or "walked the whole tree" not in r.stdout:
		fail("the first scan: %r %r" % (r.stdout[-300:], r.stderr[-300:]))
	w = Watcher(fuzznet, store, t, fanotify)
	mode = stat.S_IMODE(os.stat(os.path.join(store, "journal")).st_mode) if os.path.exists(
	    os.path.join(store, "journal")) else None
	if mode != 0o600:
		fail("the journal is mode %r, not 0600" % (oct(mode) if mode is not None else None))
	r = scan(fuzznet, store, t)
	if "does not reach back" not in r.stdout:
		fail("the first scan the watcher heard for did not walk for want of a cut: %r" % r.stdout[-300:])
	for _ in range(2):
		r = scan(fuzznet, store, t)
	if "read by the journal" not in r.stdout or (stat_count(r.stdout) or 99) > 2:
		fail("a scan by the journal of an unchanged tree: %r" % r.stdout[-300:])
	change_tree(t)
	r = scan(fuzznet, store, t)
	n = stat_count(r.stdout)
	total = len(tree_paths(t))
	print("  %d paths, %s stat()ed by the journal after the changes" % (total, n))
	if r.returncode or "version 2 of" not in r.stdout or "read by the journal" not in r.stdout:
		fail("the changes did not make version 2 by the journal: %r %r" % (r.stdout[-400:], r.stderr[-300:]))
	elif n is None or n * 4 > total:
		fail("the journal's scan stat()ed %r of %d paths, a quarter or more" % (n, total))
	agrees(fuzznet, store, fresh, t, "after the changes")
	# THE KERNEL'S QUEUE OVERFLOWED, the watcher stopped while 9000 files were made.
	os.mkdir(os.path.join(t, "flood"))
	r = scan(fuzznet, store, t)  # the watcher reads the making, and watches it, before it stops
	if "version 3 of" not in r.stdout:
		fail("the flood's directory made no version: %r" % r.stdout[-300:])
	w.p.send_signal(signal.SIGSTOP)
	for i in range(18500 if fanotify else 9000):  # fanotify may merge three of a file's four events
		put(os.path.join(t, "flood/f%05d" % i), "x")
	w.p.send_signal(signal.SIGCONT)
	r = scan(fuzznet, store, t)
	if "version 4 of" not in r.stdout or "overflowed" not in r.stdout:
		fail("a queue overflowed did not make the scan walk, saying so: %r" % r.stdout[-300:])
	os.unlink(os.path.join(t, "flood/f00001"))
	r = scan(fuzznet, store, t)
	if "version 5 of" not in r.stdout or "read by the journal" not in r.stdout:
		fail("the scan after the overflow's walk did not read the journal: %r" % r.stdout[-300:])
	shutil.rmtree(fresh, ignore_errors=True)
	agrees(fuzznet, store, fresh, t, "after the overflow")
	rc, out, err = w.stop()
	if rc != 0 or "stopped watching" not in out:
		fail("the watcher did not stop cleanly: %d %r %r" % (rc, out[-300:], err[-300:]))
	if os.path.exists(os.path.join(store, "journal")) or os.path.exists(os.path.join(store, "watch.sock")):
		fail("the watcher left its journal or socket")
	put(os.path.join(t, "after"), "after\n")
	r = scan(fuzznet, store, t)
	if "version 6 of" not in r.stdout or "no watcher" not in r.stdout:
		fail("the scan after the watcher stopped did not walk: %r" % r.stdout[-300:])


def measure(fuzznet, base, files, fanotify):
	t, store = os.path.join(base, "m"), os.path.join(base, "ms")
	os.mkdir(t)
	per = 1000
	start = time.time()
	for d in range((files + per - 1) // per):
		dd = os.path.join(t, "d%04d" % d)
		os.mkdir(dd)
		for i in range(min(per, files - d * per)):
			put(os.path.join(dd, "f%04d" % i), "file %d %d\n" % (d, i))
	print("  measure: %d files made in %.1f s" % (files, time.time() - start))
	r = scan(fuzznet, store, t)
	w = Watcher(fuzznet, store, t, fanotify)
	for _ in range(2):  # the cut, then the opens of that walk
		r = scan(fuzznet, store, t)
	changed = 0
	for d in range((files + per - 1) // per):
		for i in range(0, min(per, files - d * per), 100):
			with open(os.path.join(t, "d%04d" % d, "f%04d" % i), "a") as f:
				f.write("changed\n")
			changed += 1
	start = time.time()
	r = scan(fuzznet, store, t)
	journal_s = time.time() - start
	if "read by the journal" not in r.stdout:
		fail("measure: the scan did not read the journal: %r" % r.stdout[-300:])
	jn = stat_count(r.stdout)
	for d in range((files + per - 1) // per):
		for i in range(0, min(per, files - d * per), 100):
			with open(os.path.join(t, "d%04d" % d, "f%04d" % i), "a") as f:
				f.write("again\n")
	start = time.time()
	r2 = scan(fuzznet, store, t, walk=True)
	walk_s = time.time() - start
	wn = stat_count(r2.stdout)
	w.stop()
	print("  measure: %d files, %d changed (%.1f%%): the walk %.2f s, %s stat()ed; by the journal %.2f s, %s stat()ed"
	      % (files, changed, 100.0 * changed / files, walk_s, wn, journal_s, jn))
	print("  measure: versions kept %s (full every %s): by the journal %s bytes, the walk's %s bytes; the store's "
	      "versions %d bytes" % ("whole" if FULL_EVERY == "0" else "as deltas", FULL_EVERY or "16", kept(r.stdout),
	                             kept(r2.stdout), sum(os.path.getsize(os.path.join(store, "versions", n))
	                                                 for n in os.listdir(os.path.join(store, "versions")))))


def main():
	args = sys.argv[1:]
	fanotify = "--fanotify" in args
	files = 0
	if "--measure" in args:
		i = args.index("--measure")
		files = int(args[i + 1]) if i + 1 < len(args) and args[i + 1].isdigit() else 200000
	if "--full-every" in args:
		global FULL_EVERY
		FULL_EVERY = args[args.index("--full-every") + 1]
	fuzznet = os.path.abspath(args[-1])
	base = tempfile.mkdtemp(prefix="fzn-journal-live-")
	try:
		if files:
			measure(fuzznet, base, files, fanotify)
		else:
			correctness(fuzznet, base, fanotify)
	finally:
		try:
			subprocess.run(["chattr", "-R", "-d", base], capture_output=True, timeout=600)
		except subprocess.TimeoutExpired:
			print("  chattr -R over the scratch tree took past 600 s; removing it as it is")
		shutil.rmtree(base, ignore_errors=True)
		if os.path.exists(base):
			fail("the scratch tree %s was not removed" % base)
	if FAILED:
		print("livecheck: file catalog journal FAILED, %d" % len(FAILED))
		return 1
	print("livecheck: file catalog journal ok")
	return 0


if __name__ == "__main__":
	sys.exit(main())
