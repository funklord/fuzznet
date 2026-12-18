#!/usr/bin/env python3
"""An estate's invite put in place over ssh, and joined by at the first start: `make livecheck`,
sec 1894.

ssh and sudo are scripts here: ssh runs what it is asked as the user it logs in as, its HOME
under this run's directory, and sudo -n becomes another the same way, or refuses one whose
password it would ask. No test here may log in anywhere.

    a  A, one estate's first host, deploys to me@box for me, root, locked and other: me and
       root are given an invite, locked is left alone as sudo asks a password, and other,
       who has a store already, is left alone; the invites are readable by their user alone
    b  A started again still keeps both
    c  me's program started there with nothing but its default store joins A's estate by
       itself, with keys it made, the invite's file gone; A keeps one invite open
    d  sec 1895: an invite made for a machine called `box` (uname a script too), and the
       program asking from this one: it waits, named at A, and joins once A grants it

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import stat
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 420.0

SSH = """#!/bin/sh
# ssh as this test has it: options and the host dropped, the command run as `me`.
while [ $# -gt 0 ]; do
	case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac
done
shift
HOME="$FAKE_HOMES/me" exec sh -c "$1"
"""
SUDO = """#!/bin/sh
# sudo -n -H -u USER as this test has it: `locked` would want a password.
while [ $# -gt 0 ]; do
	case "$1" in -u) user="$2"; shift 2 ;; -*) shift ;; *) break ;; esac
done
[ "$user" = locked ] && { echo "sudo: a password is required" >&2; exit 1; }
HOME="$FAKE_HOMES/$user" exec "$@"
"""


def main(argv):
	if len(argv) != 3:
		print("usage: live_deploy.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(45000, 2, 100, 2)
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		started = {}
		homes = os.path.join(scratch, "homes")
		fake = os.path.join(scratch, "bin")
		for d in (homes, fake):
			os.mkdir(d)
		for u in ("me", "root", "locked", "other", "away"):
			os.mkdir(os.path.join(homes, u))
		theirs = os.path.join(homes, "other", ".local", "share", "fuzznet")
		os.makedirs(theirs)
		with open(os.path.join(theirs, "1-h"), "w") as f:
			f.write("a store of somebody's own")
		for name, text in (("ssh", SSH), ("sudo", SUDO)):
			with open(os.path.join(fake, name), "w") as f:
				f.write(text)
			os.chmod(os.path.join(fake, name), 0o755)
		env = dict(os.environ, PATH=fake + ":" + os.environ["PATH"], FAKE_HOMES=homes)
		env.pop("XDG_DATA_HOME", None)
		a_dir, a_sock = os.path.join(scratch, "a"), os.path.join(sock_dir, "a")
		os.mkdir(a_dir)

		def said(sock, line):
			return ask(sock, line).strip()

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.5)

		try:
			os.environ["FZN_MACHINE_ID"] = "deploy-a"
			command(run, ["--fuzznet-dir=" + a_dir, "--new-root"], None)
			started["a"] = daemon(run, "a", a_dir, a_sock, extra=["--udp-port=%d" % base])
			said(a_sock, "set setting host net/address 127.0.0.1 %d" % base)
			r = subprocess.run([fuzznet, "deploy", "--host", "me@box", "--value", "root,locked,other", "--node-socket", a_sock],
			                   capture_output=True, text=True, timeout=120, env=env)
			out = r.stdout + r.stderr
			placed = [os.path.join(homes, u, ".local", "share", "fuzznet", "join") for u in ("me", "root")]
			if r.returncode != 2 or "the user ssh logs in as\tplaced" not in out or "root\tplaced" not in out \
			   or "locked\tleft alone" not in out or "other\tleft alone: a store is there already" not in out:
				raise failed("a: deploy ended %d and said %r" % (r.returncode, out[:600]))
			for p in placed:
				if stat.S_IMODE(os.stat(p).st_mode) != 0o600 or stat.S_IMODE(os.stat(os.path.dirname(p)).st_mode) != 0o700 \
				   or not open(p).read().startswith("FZI1:"):
					raise failed("a: %s is not an invite for its user alone" % p)
			if os.listdir(theirs) != ["1-h"] or os.path.exists(os.path.join(homes, "locked", ".local")):
				raise failed("a: a user left alone was touched")
			if said(a_sock, "get invite") != "ok 2":
				raise failed("a: A keeps %r open, not two" % said(a_sock, "get invite"))
			print("livecheck: a: two given an invite, the one sudo would ask a password of and the one with a store left alone")

			started.pop("a").stop()
			started["a"] = daemon(run, "a-again", a_dir, a_sock, extra=["--udp-port=%d" % base])
			until("b: A started again does not keep its invites", lambda: said(a_sock, "get invite") == "ok 2", 30.0)
			print("livecheck: b: A started again keeps both")

			root = said(a_sock, "get identity").split()[2]
			me = os.path.dirname(placed[0])
			os.environ["FZN_MACHINE_ID"] = "deploy-me"
			started["me"] = daemon(run, "me", me, os.path.join(sock_dir, "me"), extra=["--udp-port=%d" % (base + 1)])
			until("c: me's program never joined A's estate by itself: %r" % started["me"].stderr()[-400:],
			      lambda: said(os.path.join(sock_dir, "me"), "get identity").split()[2] == root, 120.0)
			until("c: the invite's file stays once joined", lambda: not os.path.exists(placed[0]), 90.0)
			if said(a_sock, "get invite") != "ok 1":
				raise failed("c: A keeps %r open, not one" % said(a_sock, "get invite"))
			print("livecheck: c: started there, it joined by itself with keys of its own")

			# d: FOR ANOTHER MACHINE'S NAME, asked from this one.
			named = os.path.join(scratch, "named")
			os.mkdir(named)
			with open(os.path.join(named, "uname"), "w") as f:
				f.write("#!/bin/sh\necho box\n")
			os.chmod(os.path.join(named, "uname"), 0o755)
			r = subprocess.run([fuzznet, "deploy", "--host", "me@box", "--value", "away", "--node-socket", a_sock],
			                   capture_output=True, text=True, timeout=120, env=dict(env, PATH=named + ":" + env["PATH"]))
			if "away\tplaced" not in r.stdout:
				raise failed("d: the invite for away was not placed: %r" % (r.stdout + r.stderr)[:400])
			away = os.path.join(homes, "away", ".local", "share", "fuzznet")
			os.environ["FZN_MACHINE_ID"] = "deploy-away"
			away_sock = os.path.join(sock_dir, "away")
			started["away"] = daemon(run, "away", away, away_sock, extra=["--udp-port=%d" % (base + 2)])
			until("d: the ask from another machine's name is not named at A", lambda: said(a_sock, "list invite").startswith("ok 1 "), 90.0)
			if said(away_sock, "get identity").split()[2] == root:
				raise failed("d: an invite for box let in a machine calling itself otherwise")
			if "calls itself" not in started["a"].log():
				raise failed("d: A did not say why it waits")
			waiting = said(a_sock, "list invite").split()[2]
			if said(a_sock, "grant invite " + waiting) != "ok":
				raise failed("d: A would not grant the one waiting")
			until("d: granted, it never joined", lambda: said(away_sock, "get identity").split()[2] == root, 120.0)
			print("livecheck: d: asked from another machine's name, it waited until A said yes")
			print("livecheck: an estate's invite deployed over ssh: passed")
			return 0
		finally:
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
