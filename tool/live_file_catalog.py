#!/usr/bin/env python3
"""The file catalog from the command line, sec 2049: a tree scanned, restored, and the two read apart.

    python3 tool/live_file_catalog.py PATH_TO_FUZZNET

A tree with every kind of path -- directories with odd modes, set-id and sticky bits, an empty
file, one of three pieces' worth of bytes, a sparse one, three names of one inode, symlinks,
a fifo, a socket, a user.* attribute, an access ACL and a default one, an inode flag, times
to the nanosecond -- is scanned by `fuzznet catalog-scan`, restored by `catalog-restore`, and
the restored tree read by Python's own os.lstat and os.listxattr against the first: the
witness is not the catalog's own code. Then the history: a scan of an unchanged tree and one
after an access time alone make no version, a chmod makes version 2, `catalog-diff 1 2` says
that and nothing else, `catalog-list --at 1` still says the old mode; a store others can read
is refused.

What the filesystem or a run without root cannot make is skipped with a word, never passed.
Bounded: each command under a 120 s timeout; the scratch tree is removed whole.
Exit 0 on a pass, 1 on a failure.
"""

import os
import stat
import subprocess
import sys
import tempfile

FAILED = []


def fail(what):
	FAILED.append(what)
	print("livecheck: FAILED -- " + what)


def run(argv):
	return subprocess.run(argv, capture_output=True, text=True, timeout=120)


def acl(uid):
	"""An access ACL in the kernel's form: version 2, then (tag, perm, id) little-endian."""
	out = (2).to_bytes(4, "little")
	for tag, perm, ident in ((1, 6, 0xffffffff), (2, 4, uid), (4, 4, 0xffffffff), (0x10, 4, 0xffffffff),
	                         (0x20, 0, 0xffffffff)):
		out += tag.to_bytes(2, "little") + perm.to_bytes(2, "little") + ident.to_bytes(4, "little")
	return out


def make_tree(src):
	have = {}
	os.mkdir(src, 0o750)
	os.chmod(src, 0o750)
	for d, m in (("sub", 0o700), ("sticky", 0o1777), ("sub/deeper", 0o555)):
		os.mkdir(os.path.join(src, d))
		os.chmod(os.path.join(src, d), m)
	with open(os.path.join(src, "plain"), "wb") as f:
		f.write(b"a file\n")
	os.chmod(os.path.join(src, "plain"), 0o640)
	open(os.path.join(src, "empty"), "wb").close()
	with open(os.path.join(src, "big"), "wb") as f:
		f.write(bytes((i * 131 >> 2) & 0xff for i in range(3 * 1024 * 1024 + 17)))
	with open(os.path.join(src, "setid"), "wb") as f:
		f.write(b"#!/bin/sh\n")
	os.chmod(os.path.join(src, "setid"), 0o6755)
	with open(os.path.join(src, "sparse"), "wb") as f:
		f.write(b"a" * 4096)
		f.seek(1 << 20)
		f.write(b"b" * 5000)
		f.truncate(3 << 20)
	os.link(os.path.join(src, "plain"), os.path.join(src, "plain-again"))
	os.link(os.path.join(src, "plain"), os.path.join(src, "sub", "plain-third"))
	os.symlink("../plain", os.path.join(src, "sub", "link"))
	os.symlink("nowhere/at/all", os.path.join(src, "dangling"))
	os.mkfifo(os.path.join(src, "fifo"), 0o620)
	os.mknod(os.path.join(src, "socket"), stat.S_IFSOCK | 0o600)
	try:
		os.mknod(os.path.join(src, "null"), stat.S_IFCHR | 0o666, os.makedev(1, 3))
		have["devices"] = True
	except PermissionError:
		print("  skip: devices need root to make: none in the tree")
	try:
		os.setxattr(os.path.join(src, "plain"), "user.fuzznet", b"\x01\x02 bytes")
		have["xattr"] = True
	except OSError:
		print("  skip: no user.* extended attributes on this filesystem")
	try:
		os.setxattr(os.path.join(src, "big"), "system.posix_acl_access", acl(os.getuid()))
		os.setxattr(os.path.join(src, "sub"), "system.posix_acl_default", acl(os.getuid()))
		have["acl"] = True
	except OSError:
		print("  skip: no ACLs on this filesystem")
	flagged = run(["chattr", "+d", os.path.join(src, "empty")])
	if flagged.returncode == 0:
		have["flags"] = True
	else:
		print("  skip: no settable inode flags here (%s)" % flagged.stderr.strip()[:80])
	for name, a, m in (("plain", (1600000000, 987654321), (1700000000, 123456789)),
	                   ("sub/link", (1600000001, 1), (1700000001, 2)),
	                   ("fifo", (1600000002, 3), (1700000002, 4)),
	                   ("sub/deeper", (1600000003, 5), (1700000003, 6)),
	                   ("sub", (1600000004, 7), (1700000004, 8)),
	                   ("", (1600000005, 9), (1700000005, 10))):
		os.utime(os.path.join(src, name) if name else src,
		         ns=(a[0] * 10**9 + a[1], m[0] * 10**9 + m[1]), follow_symlinks=False)
	return have


def walk(top):
	"""Every path under `top`, relative, in a set order."""
	out = [""]
	for here, dirs, files in os.walk(top):
		dirs.sort()
		for n in sorted(dirs + files):
			out.append(os.path.relpath(os.path.join(here, n), top))
	return sorted(set(out))


def flags_of(path):
	got = run(["lsattr", "-d", path])
	return got.stdout.split()[0] if got.returncode == 0 and got.stdout else None


def described(top, rel, inodes):
	p = os.path.join(top, rel) if rel else top
	st = os.lstat(p)
	d = {"mode": oct(st.st_mode), "uid": st.st_uid, "gid": st.st_gid, "size": st.st_size,
	     "mtime": st.st_mtime_ns}
	if stat.S_ISLNK(st.st_mode):
		d["target"] = os.readlink(p)
	if stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
		d["rdev"] = st.st_rdev
	if stat.S_ISREG(st.st_mode):
		with open(p, "rb") as f:
			d["bytes"] = f.read()
		d["blocks_small"] = st.st_blocks * 512 < st.st_size
		if st.st_nlink > 1:
			d["link"] = inodes.setdefault(st.st_ino, len(inodes))
	if not stat.S_ISLNK(st.st_mode):
		try:
			d["xattrs"] = sorted((n, os.getxattr(p, n, follow_symlinks=False))
			                     for n in os.listxattr(p, follow_symlinks=False))
		except OSError:
			pass
		if stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode):
			d["flags"] = flags_of(p)
	return d


def main(argv):
	if len(argv) != 2:
		print("usage: live_file_catalog.py PATH_TO_FUZZNET", file=sys.stderr)
		return 2
	fuzznet = os.path.abspath(argv[1])
	old_umask = os.umask(0o022)
	scratch = tempfile.mkdtemp(prefix="fzn-live-file-catalog.")
	try:
		src, dst, store = (os.path.join(scratch, n) for n in ("src", "dst", "store"))
		have = make_tree(src)
		# ACCESS TIMES BY lstat ALONE, which moves none: reading the trees
		# below would move them, the witness disturbing what it measures.
		paths = walk(src)
		atimes = {rel: os.lstat(os.path.join(src, rel) if rel else src).st_atime_ns for rel in paths}
		scan = run([fuzznet, "catalog-scan", "--store", store, src])
		if scan.returncode or "version 1 of" not in scan.stdout:
			fail("the first scan did not make version 1: %r %r" % (scan.stdout[-300:], scan.stderr[-300:]))
			return 1
		st = os.stat(store)
		if stat.S_IMODE(st.st_mode) != 0o700:
			fail("the store was made mode %o, not 0700" % stat.S_IMODE(st.st_mode))
		# EVERY ATTRIBUTE, read by Python from both trees.
		restored = run([fuzznet, "catalog-restore", "--store", store, dst])
		if restored.returncode or "every attribute set" not in restored.stdout:
			fail("the restore did not set every attribute: %r %r" % (restored.stdout[-300:], restored.stderr[-600:]))
		for rel in paths:
			p = os.path.join(dst, rel) if rel else dst
			if os.path.lexists(p) and os.lstat(p).st_atime_ns != atimes[rel]:
				fail("%r's access time is not as it was" % rel)
		a, b = walk(src), walk(dst)
		if a != b:
			fail("the restored tree has other paths: %r against %r" % (sorted(set(a) ^ set(b))[:8], len(b)))
		ia, ib = {}, {}
		for rel in a:
			if rel not in b:
				continue
			da, db = described(src, rel, ia), described(dst, rel, ib)
			if da != db:
				diff = {k: (da.get(k), db.get(k)) for k in set(da) | set(db) if da.get(k) != db.get(k)}
				fail("%r is not as it was: %r" % (rel, {k: v for k, v in diff.items() if k != "bytes"}))
		if have.get("xattr") and not any(n == "user.fuzznet" for n, _ in described(dst, "plain", {})["xattrs"]):
			fail("the user.* attribute did not come back")
		if have.get("acl") and not any(n == "system.posix_acl_default" for n, _ in described(dst, "sub", {})["xattrs"]):
			fail("the default ACL did not come back")
		if not described(dst, "sparse", {})["blocks_small"]:
			print("  skip: the restored sparse file holds its holes as data here, or the source did")
		# A RESTORE INTO WHAT IS THERE is refused.
		again = run([fuzznet, "catalog-restore", "--store", store, dst])
		if again.returncode != 1 or "not an empty directory" not in again.stderr:
			fail("a restore over a tree was not refused: %r" % again.stderr[-300:])
		# THE HISTORY.
		same = run([fuzznet, "catalog-scan", "--store", store, src])
		if same.returncode or "no new version" not in same.stdout:
			fail("a scan of an unchanged tree made a version: %r" % same.stdout[-300:])
		os.utime(os.path.join(src, "empty"),
		         ns=(1650000000 * 10**9, os.lstat(os.path.join(src, "empty")).st_mtime_ns))
		atime = run([fuzznet, "catalog-scan", "--store", store, src])
		if atime.returncode or "no new version" not in atime.stdout:
			fail("an access time alone made a version: %r" % atime.stdout[-300:])
		os.chmod(os.path.join(src, "plain"), 0o600)
		two = run([fuzznet, "catalog-scan", "--store", store, src])
		if two.returncode or "version 2 of" not in two.stdout:
			fail("a chmod did not make version 2: %r" % two.stdout[-300:])
		diff = run([fuzznet, "catalog-diff", "--store", store, "1", "2"])
		lines = sorted(diff.stdout.splitlines())
		want = sorted(['~ "plain": mode', '~ "plain-again": mode', '~ "sub/plain-third": mode'])
		if diff.returncode or lines != want:
			fail("catalog-diff 1 2 did not say the mode of three names and nothing else: %r" % lines)
		old = run([fuzznet, "catalog-list", "--store", store, "--at", "1", "plain"])
		new = run([fuzznet, "catalog-list", "--store", store, "plain"])
		if old.returncode or "0640" not in old.stdout or new.returncode or "0600" not in new.stdout:
			fail("catalog-list did not say plain's mode at 1 and at 2: %r %r" % (old.stdout[-200:], new.stdout[-200:]))
		listed = run([fuzznet, "catalog-list", "--store", store])
		if listed.returncode or len([l for l in listed.stdout.splitlines() if " entries, " in l]) != 2:
			fail("catalog-list did not list two versions: %r" % listed.stdout[-300:])
		# A STORE OTHERS CAN READ is refused.
		os.chmod(store, 0o755)
		exposed = run([fuzznet, "catalog-list", "--store", store])
		os.chmod(store, 0o700)
		if exposed.returncode != 1 or "yours alone" not in exposed.stderr:
			fail("a store others can read was used: %r" % exposed.stderr[-300:])
	finally:
		os.umask(old_umask)
		for here, dirs, files in os.walk(scratch):
			for n in dirs:
				os.chmod(os.path.join(here, n), 0o700)
		run(["chattr", "-R", "-i", "-a", scratch])
		subprocess.run(["rm", "-rf", "--one-file-system", "--", scratch], timeout=60)
		if os.path.exists(scratch):
			fail("the scratch tree %s was left" % scratch)
	if FAILED:
		return 1
	print("livecheck: a tree scanned, restored and read again by another hand, and its history: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
