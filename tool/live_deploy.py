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
       program asking from this one: it waits, named at A, and is let in while it is off
    e  sec 1897: A started again still has it let in, and it joins with nobody asked twice
    f  an invite that could not be put in place is ended, and one is ended by its name
       alone: neither is there at A's next start
    g  an invite asked first by one that gives no name waits, and the machine it was made
       for, asking after it, is let in all the same
    h  one turned away does not come back open at A's next start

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

live_trim.DEADLINE = time.monotonic() + 640.0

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
[ "$user" = full ] && case "$*" in *"cat >"*) echo "no space left" >&2; exit 1 ;; esac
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
	base = free_slot(45000, 2, 100, 5)
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		started = {}
		homes = os.path.join(scratch, "homes")
		# IN /tmp, as a TMPDIR of /dev/shm runs no program, and the real ssh was asked instead.
		fake = os.path.join(sock_dir, "bin")
		for d in (homes, fake):
			os.mkdir(d)
		for u in ("me", "root", "locked", "other", "away", "full", "here", "gone"):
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
			named = os.path.join(sock_dir, "named")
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
			row = [r for r in said(a_sock, "list invite open").split()[2:] if r.split(",")[4] == "box"]
			if len(row) != 1 or row[0].split(",")[2:4] != ["waits", "kept"] or row[0].split(",")[5] != waiting:
				raise failed("d: A does not list it as waiting: %r" % said(a_sock, "list invite open"))
			started.pop("away").stop()
			if said(a_sock, "grant invite " + waiting) != "ok":
				raise failed("d: A would not grant the one waiting")
			print("livecheck: d: asked from another machine's name, it waited until A said yes")

			# e: LET IN WHILE IT IS OFF, and A started again before it comes.
			def again():
				started.pop("a").stop()
				os.environ["FZN_MACHINE_ID"] = "deploy-a"
				started["a"] = daemon(run, "a-again-%d" % len(run.started), a_dir, a_sock, extra=["--udp-port=%d" % base])
				until("A does not answer, started again", lambda: said(a_sock, "get invite").startswith("ok "), 30.0)

			def listed():
				return [r.split(",") for r in said(a_sock, "list invite open").split()[2:]]

			again()
			until("e: A started again forgot who it let in: %r" % listed(),
			      lambda: [r[2] for r in listed() if r[5] == waiting] == ["granted"], 30.0)
			os.environ["FZN_MACHINE_ID"] = "deploy-away"
			started["away"] = daemon(run, "away-again", away, away_sock, extra=["--udp-port=%d" % (base + 2)])
			until("e: let in before A was started again, it never joined", lambda: said(away_sock, "get identity").split()[2] == root, 150.0)
			print("livecheck: e: let in, and A started again before it came: it joined, nobody asked twice")

			# f: NOT PUT IN PLACE, and one ended by its name.
			before = listed()
			if len(before) != 1 or before[0][2] != "open":
				raise failed("f: A lists %r, not root's invite alone" % before)
			r = subprocess.run([fuzznet, "deploy", "--host", "me@box", "--value", "full", "--node-socket", a_sock],
			                   capture_output=True, text=True, timeout=120, env=env)
			if r.returncode != 1 or "not put in place, and is ended" not in r.stderr or listed() != before:
				raise failed("f: an invite that went nowhere stays open: %d %r %r" % (r.returncode, r.stderr[:300], listed()))
			cli = subprocess.run([fuzznet, "host-invite-end", "--id", before[0][0], "--node-socket", a_sock],
			                     capture_output=True, text=True, timeout=60, env=env)
			if cli.returncode != 0 or listed():
				raise failed("f: an invite would not end by its name: %r %r" % (cli.stderr[:300], listed()))
			if "no open invite" not in said(a_sock, "remove invite " + before[0][0]):
				raise failed("f: one ended is ended again")
			again()
			if listed():
				raise failed("f: one ended is back at the next start: %r" % listed())
			print("livecheck: f: one that went nowhere and one ended by its name are gone for good")

			# g: THE MACHINE IT WAS MADE FOR, after one that gives no name.
			r = subprocess.run([fuzznet, "deploy", "--host", "me@box", "--value", "here,gone", "--node-socket", a_sock],
			                   capture_output=True, text=True, timeout=120, env=env)
			codes = {u: os.path.join(homes, u, ".local", "share", "fuzznet", "join") for u in ("here", "gone")}
			if "here\tplaced" not in r.stdout or "gone\tplaced" not in r.stdout:
				raise failed("g: the invites were not placed: %r" % (r.stdout + r.stderr)[:400])
			taker, taker_sock = os.path.join(scratch, "taker"), os.path.join(sock_dir, "taker")
			os.mkdir(taker)
			os.environ["FZN_MACHINE_ID"] = "deploy-taker"
			started["taker"] = daemon(run, "taker", taker, taker_sock, extra=["--udp-port=%d" % (base + 3)])
			if said(taker_sock, "add join " + open(codes["here"]).read().strip()) != "ok asking":
				raise failed("g: the taker would not ask")
			until("g: the one that gives no name does not wait", lambda: [r[2] for r in listed()].count("waits") == 1, 60.0)
			here_sock = os.path.join(sock_dir, "here")
			os.environ["FZN_MACHINE_ID"] = "deploy-here"
			started["here"] = daemon(run, "here", os.path.dirname(codes["here"]), here_sock, extra=["--udp-port=%d" % (base + 4)])
			until("g: the machine it was made for is held up by the other", lambda: said(here_sock, "get identity").split()[2] == root, 150.0)
			if said(taker_sock, "get identity").split()[2] == root:
				raise failed("g: the one that gave no name was let in")
			print("livecheck: g: the machine it was made for came in past one that gave no name")

			# h: TURNED AWAY stays so.
			if said(taker_sock, "add join " + open(codes["gone"]).read().strip()) != "ok asking in place of another code":
				raise failed("h: the taker would not ask again")
			until("h: it does not wait", lambda: [r[2] for r in listed()] == ["waits"], 60.0)
			if said(a_sock, "remove invite " + listed()[0][5]) != "ok" or listed():
				raise failed("h: it was not turned away: %r" % listed())
			again()
			if listed():
				raise failed("h: one turned away is back open at the next start: %r" % listed())
			print("livecheck: h: one turned away does not come back")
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
