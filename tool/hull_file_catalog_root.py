#!/usr/bin/env python3
"""The file catalog scanned and restored as root, in a hull machine: sec 2061.

    hull_file_catalog_root.py PATH_TO_FUZZNET PATH_TO_FILE_CATALOG_TEST

A restore as root sets what no other user can -- other owners, devices, set-id bits on
another's file, `trusted.*` and `security.*` attributes, the immutable and append-only
flags -- and `test-run`, as the account `test`, cannot be root. So a throwaway hull machine
is: a q35 vm on the host's kernel (`(profile full)`, for its loop and ext4 modules), its
root the host's system overlaid in its own memory, no network. In it, as its real root,
this script makes an ext4 filesystem in a file and mounts it -- ext4 for ACLs, user.* and
trusted.* attributes and every inode flag; the overlay and tmpfs lack some -- and runs
`tool/live_file_catalog.py --every-kind` with its scratch there, so a kind it could not
make is a failure rather than a skip. That script's own lstat, listxattr and lsattr
reading of the two trees is the comparison. Then `file_catalog_test` runs there as root too,
the suite's own checks over the kinds only root can make (its devices). Last, the owners'
names with the machine's passwd and group files gone a moment -- moved away in the guest's
own overlay, as a rewrite or a directory service down leaves them: a scan of the unchanged
tree must make no version and keep `root` as the name (sec 2061). And the change journal as
root, sec 2072: `catalog_journal_test --fanotify` (beside file_catalog_test) and
`tool/live_file_catalog_journal.py --fanotify`, the watcher hearing the whole ext4 filesystem
by fanotify, each kind of change -- an inode flag set by chattr among them -- read by the
journal into the version a walk makes.

BOUNDED FROM INSIDE: the guest's run of the live test has 300 s; the machine's `hull run`
has DEADLINE_S, under `timeout`; what still runs in this run's scratch afterwards -- a
`hull core` names nothing else of it -- is stopped (hull_nat's stop_stragglers). The
filesystem is a sparse file of at most 1536 MiB in the guest's memory, gone with it.
Exit 0 on a pass, 1 on a failure, 2 when hull or /dev/kvm is not there to run it.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile

TOOL = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TOOL)
from hull_nat import stop_stragglers  # noqa: E402

DEADLINE_S = 1200
GUEST_S = 300
IMAGE = "/tmp/fzn-file-catalog.ext4"
MOUNT = "/mnt/fzn-file-catalog"


def names_kept(fuzznet, said):
	"""A scan with no passwd or group file to ask makes no version and keeps the names.
	None on a pass, else what failed. The files are put back whatever happens."""
	tree, store = os.path.join(MOUNT, "names-src"), os.path.join(MOUNT, "names-store")
	os.mkdir(tree, 0o755)
	with open(os.path.join(tree, "file"), "wb") as f:
		f.write(b"root's\n")
	first = subprocess.run([fuzznet, "catalog-scan", "--store", store, tree], capture_output=True, text=True,
	                       timeout=60)
	if first.returncode or "version 1 of" not in first.stdout:
		return "the names tree's first scan: %r %r" % (first.stdout[-300:], first.stderr[-300:])
	moved = []
	try:
		for name in ("/etc/passwd", "/etc/group"):
			os.rename(name, name + ".fzn-away")
			moved.append(name)
		again = subprocess.run([fuzznet, "catalog-scan", "--store", store, tree], capture_output=True,
		                       text=True, timeout=60)
	finally:
		for name in moved:
			os.rename(name + ".fzn-away", name)
	said.append("names, passwd and group away: %s%s" % (again.stdout, again.stderr))
	if again.returncode or "no new version" not in again.stdout:
		return "a scan with no passwd or group file to ask made a version: %r" % again.stdout[-300:]
	listed = subprocess.run([fuzznet, "catalog-list", "--store", store, "file"], capture_output=True,
	                        text=True, timeout=60)
	if "0 (root) 0 (root)" not in listed.stdout:
		return "the owner's names were not kept: %r" % listed.stdout[-300:]
	return None


def guest(fuzznet, unit_test, volume):
	"""Inside the machine, as its root: the filesystem made, the live test run on it."""
	said = []

	def step(argv):
		r = subprocess.run(argv, capture_output=True, text=True, timeout=60)
		said.append("$ %s -> %d %s%s" % (" ".join(argv), r.returncode, r.stdout, r.stderr))
		return r.returncode == 0

	result = {"ok": False}
	try:
		if os.geteuid() != 0:
			result["why"] = "the guest's command ran as uid %d, not root" % os.geteuid()
		elif not ((step(["modprobe", "loop"]) or os.path.exists("/dev/loop-control"))
		          and step(["truncate", "-s", "1536M", IMAGE]) and step(["mkfs.ext4", "-q", IMAGE])
		          and step(["mkdir", "-p", MOUNT]) and step(["mount", "-o", "loop", IMAGE, MOUNT])):
			result["why"] = "no ext4 filesystem could be made to scan"
		else:
			env = dict(os.environ, TMPDIR=MOUNT)
			try:
				r = subprocess.run(["python3", os.path.join(TOOL, "live_file_catalog.py"), "--every-kind",
				                    fuzznet], capture_output=True, text=True, timeout=GUEST_S, env=env)
				said.append(r.stdout + r.stderr)
				result["ok"] = r.returncode == 0
				if r.returncode:
					result["why"] = "live_file_catalog.py --every-kind answered %d as root" % r.returncode
			except subprocess.TimeoutExpired:
				result["why"] = "live_file_catalog.py ran past %d s" % GUEST_S
			if result["ok"]:
				try:
					r = subprocess.run([unit_test], capture_output=True, text=True, timeout=GUEST_S, env=env)
					said.append(r.stdout + r.stderr)
					if r.returncode:
						result["ok"] = False
						result["why"] = "file_catalog_test answered %d as root" % r.returncode
					elif "skip: devices need root" in r.stdout:
						result["ok"] = False
						result["why"] = "file_catalog_test ran as root and still made no devices"
				except subprocess.TimeoutExpired:
					result["ok"] = False
					result["why"] = "file_catalog_test ran past %d s" % GUEST_S
			if result["ok"]:
				why = names_kept(fuzznet, said)
				if why:
					result["ok"] = False
					result["why"] = why
			journal_test = os.path.join(os.path.dirname(unit_test), "catalog_journal_test")
			for name, argv in (("catalog_journal_test --fanotify", [journal_test, "--fanotify"]),
			                   ("live_file_catalog_journal.py --fanotify",
			                    ["python3", os.path.join(TOOL, "live_file_catalog_journal.py"), "--fanotify",
			                     fuzznet])):
				if not result["ok"]:
					break
				try:
					r = subprocess.run(argv, capture_output=True, text=True, timeout=GUEST_S, env=env)
					said.append(r.stdout[-4000:] + r.stderr[-4000:])
					if r.returncode:
						result["ok"] = False
						result["why"] = "%s answered %d as root" % (name, r.returncode)
				except subprocess.TimeoutExpired:
					result["ok"] = False
					result["why"] = "%s ran past %d s" % (name, GUEST_S)
			step(["umount", MOUNT])
	except Exception as e:  # noqa: BLE001 -- whatever stops the guest is what the host must hear
		result["why"] = "the guest stopped: %r" % e
	result["said"] = "\n".join(said)[-12000:]
	tmp = os.path.join(volume, ".result.json.tmp")
	with open(tmp, "w") as f:
		json.dump(result, f)
	os.rename(tmp, os.path.join(volume, "result.json"))
	return 0


def main(argv):
	if len(argv) == 5 and argv[1] == "--guest":
		return guest(argv[2], argv[3], argv[4])
	if len(argv) != 3:
		print("usage: hull_file_catalog_root.py PATH_TO_FUZZNET PATH_TO_FILE_CATALOG_TEST", file=sys.stderr)
		return 2
	hull = os.environ.get("HULL") or shutil.which("hull")
	if not hull or not os.access(hull, os.X_OK):
		print("catalog-root-check: SKIPPED -- no hull on the PATH: install the hull package "
		      "(a developer's build: HULL=PATH)")
		return 2
	if not os.access("/dev/kvm", os.R_OK | os.W_OK):
		print("catalog-root-check: SKIPPED -- /dev/kvm is not open to this user")
		return 2
	fuzznet, unit_test = os.path.abspath(argv[1]), os.path.abspath(argv[2])
	for program in (fuzznet, unit_test):
		if not os.access(program, os.X_OK):
			print("catalog-root-check: FAILED -- %s is not a program" % program)
			return 1
	result, strays, out_text = None, [], ""
	with tempfile.TemporaryDirectory(prefix="fzn-hull-catalog.") as scratch:
		volume = os.path.join(scratch, "vol")
		os.mkdir(volume)
		conf = os.path.join(scratch, "machine.conf")
		args = " ".join('"%s"' % a for a in (os.path.abspath(__file__), "--guest", fuzznet, unit_test, "/vol"))
		with open(conf, "w") as f:
			f.write('(machine (source "dir:/") (backend vm) (mutable overlay) (memory "2G")\n'
			        '\t(hostname "fzn-catalog-root") (network none) (tuning (vm (profile full)))\n'
			        '\t(volumes (volume (host "%s") (guest "/vol")))\n'
			        '\t(command "/usr/bin/python3" %s))\n' % (volume, args))
		out_path = os.path.join(scratch, "hull.out")
		env = dict(os.environ, HULL_CORE_IDLE="1")
		with open(out_path, "w") as out:
			p = subprocess.Popen(["timeout", str(DEADLINE_S), hull, "run", "-f", conf], cwd=scratch,
			                     stdout=out, stderr=subprocess.STDOUT, env=env, start_new_session=True)
			try:
				p.wait(timeout=DEADLINE_S + 30)
			except subprocess.TimeoutExpired:
				os.killpg(p.pid, signal.SIGTERM)
				try:
					p.wait(timeout=20)
				except subprocess.TimeoutExpired:
					os.killpg(p.pid, signal.SIGKILL)
					p.wait()
		strays = stop_stragglers(scratch)
		with open(out_path) as f:
			out_text = f.read()
		path = os.path.join(volume, "result.json")
		if os.path.exists(path):
			with open(path) as f:
				result = json.load(f)
	bad = []
	if result is None:
		bad.append("the machine wrote no result; hull said:\n" + out_text[-2000:])
	else:
		print(result.get("said", ""))
		if not result.get("ok"):
			bad.append(result.get("why", "no reason given"))
	if strays:
		bad.append("left running in its scratch, now stopped: %r" % strays)
	if bad:
		for b in bad:
			print("catalog-root-check: FAILED -- " + b)
		return 1
	print("catalog-root-check: every kind scanned and restored as root in a hull machine, "
	      "read again by another hand: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
