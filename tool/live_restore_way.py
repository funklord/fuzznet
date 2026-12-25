#!/usr/bin/env python3
"""A device joined twice is told why at once; a restore beside a thief, and the way out: `make livecheck`, sec 2035.

fuzzypickles' stolen-phone walk, items J and K. Daemons on loopback, rounds cut
short (the faults build), each a machine of its own: A a person's only device,
D a device joined to it, F a friend, R a device nobody has used where A's backup
is restored while A runs on (stolen), H another device joined to R.

    a  D, joined by A's code, asks again by a new one: `host-join` ends within its
       wait saying A refused it as already paired there and to reset it first,
       and `get join` says so (it waited the node's five minutes, said nothing)
    b  A and F friends, a line each way, A backed up. At R, `restore` without
       `--value yes` restores nothing and says what a restore is not for
    c  with it, R is A, and says the way out
    d  H joins by R's code and is put in charge; R writes a line, and at once
       `host-hand-over --host H` at R ends only once H holds F and every line --
       looked at the moment it ends (taken out before that, they were gone once
       in two); a file on R alone, which H fetches only when asked there, is
       said so
    e  at H, A's key taken out for all your devices

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0
WHO = ("a", "d", "f", "r", "h")
PASS = "correct horse battery"


def main(argv):
	if len(argv) != 3:
		print("usage: live_restore_way.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "4"
	base = free_slot(53600, 5, 60, 5)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key = {}, {}

		def up(who, root=False):
			os.environ["FZN_MACHINE_ID"] = "restore-way-" + who
			os.mkdir(dirs[who])
			if root:
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def cli(who, *args, given=None, within=120):
			r = subprocess.run([fuzznet, args[0], "--node-socket", socks[who]] + list(args[1:]), capture_output=True,
			                   text=True, timeout=within, input=given)
			return r.returncode, r.stdout + r.stderr

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					got = test()
				except (OSError, IndexError):
					got = None
				if got:
					return got
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.3)

		def me(who, word=1):
			return said(who, "get identity").split()[word]

		def join(who, by):
			code = does(by, "add invite delegable").split()[1]
			until("%s's asking was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 20.0)
			until("%s never joined %s" % (who, by), lambda: me(who, 2) == me(by, 2))
			until("%s took no address" % who,
			      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 90.0)

		try:
			up("a", root=True)
			does("a", "set setting host net/address 127.0.0.1 " + port["a"])
			up("d")
			join("d", "a")
			code = does("a", "add invite delegable").split()[1]
			began = time.monotonic()
			rc, out = cli("d", "host-join", "--code", code, within=60)
			if rc == 0 or "already paired here" not in out or "reset it first" not in out:
				raise failed("a: D, joined already, asked again and `host-join` said %d %r" % (rc, out))
			got = said("d", "get join")
			if not got.startswith("ok refused ") or "reset it first" not in got:
				raise failed("a: D's `get join` said %r" % got)
			print("livecheck: a: a device joined already is told at once (%.1f s) why, and to reset first"
			      % (time.monotonic() - began))
			started.pop("d").stop()

			up("f", root=True)
			does("f", "set setting host net/address 127.0.0.1 " + port["f"])
			person = me("a", 2)
			card = os.path.join(scratch, "card")
			with open(card, "w") as f:
				f.write(does("a", "get card funk").split(" ", 1)[1])
			does("f", "add contact funk " + card)
			key["f"] = me("f")
			until("F's request never came", lambda: key["f"] in said("a", "list request"))
			does("a", "grant request %s carl" % key["f"])
			until("F never had A", lambda: person in said("f", "list contact"))
			does("a", "add message carl out %s line-from-a" % os.urandom(16).hex())
			until("F never had A's line", lambda: "line-from-a" in said("f", "list message funk"))
			does("f", "add message funk out %s line-from-f" % os.urandom(16).hex())
			until("A never had F's line", lambda: "line-from-f" in said("a", "list message carl"))
			backup = os.path.join(scratch, "a.fzb")
			does("a", "put backup-file %s %s" % (backup, PASS.replace(" ", "%20")))
			key["a"] = me("a")

			up("r")
			rc, out = cli("r", "restore", "--from", backup, given=PASS + "\n")
			if rc != 1 or "lost or stolen" not in out or "host-join" not in out or "only device" not in out:
				raise failed("b: a restore not confirmed said %d %r" % (rc, out))
			time.sleep(2.0)
			if me("r") == key["a"]:
				raise failed("b: a restore not confirmed restored")
			print("livecheck: b: a restore not confirmed restores nothing and says what it is not for")

			rc, out = cli("r", "restore", "--from", backup, "--value", "yes", given=PASS + "\n")
			if rc or "host-hand-over" not in out:
				raise failed("c: the restore said %d %r" % (rc, out))
			until("c: restored, R is not A", lambda: me("r") == key["a"], 30.0)
			until("c: R never took its address",
			      lambda: said("r", "set setting host net/address 127.0.0.1 " + port["r"]) == "ok", 90.0)
			print("livecheck: c: restored, with the way out said")

			up("h")
			join("h", "r")
			key["h"] = me("h")
			until("d: R would not put H in charge",
			      lambda: cli("r", "estate-root-add", "--key", key["h"])[0] == 0, 90.0)
			until("d: H never knew it was in charge", lambda: key["h"] in said("h", "list root"), 90.0)
			# A LINE WRITTEN AT R THE MOMENT BEFORE, which H cannot hold yet.
			does("r", "add message carl out %s line-from-r" % os.urandom(16).hex())
			had = "line-from-r" in said("h", "list message carl")
			rc, out = cli("r", "host-hand-over", "--host", key["h"], within=400)
			contacts, lines = said("h", "list contact"), said("h", "list message carl")
			counted = [l for l in out.splitlines() if "holds everything" in l]
			if rc or not counted or counted[0].endswith(": 0 thing(s)") or "host-gone --host " + key["a"] not in out:
				raise failed("d: host-hand-over said %d %r" % (rc, out))
			if key["f"] not in contacts and "carl" not in contacts:
				raise failed("d: handed over, H has not F: %r" % contacts[:300])
			if "line-from-a" not in lines or "line-from-f" not in lines or "line-from-r" not in lines:
				raise failed("d: handed over, H has not every line: %r" % lines[:400])
			print("livecheck: d: handed over only once H held F and every line (H had the last before it began: %s; %s)"
			      % (had, [l for l in out.splitlines() if "lacks" in l][:1] or "nothing lacking said"))

			# A FILE ON R ALONE, which H fetches only when asked there: said so, the rest held.
			kept = os.path.join(scratch, "photo")
			with open(kept, "wb") as f:
				f.write(os.urandom(200000))
			does("r", "put file " + kept)
			rc, out = cli("r", "host-hand-over", "--host", key["h"], within=400)
			if rc != 1 or "not 1 file(s)" not in out or "every contact, line and note" not in out:
				raise failed("d: a hand-over lacking a file said %d %r" % (rc, out[-600:]))
			print("livecheck: d: a file on R alone is said so, and the rest held")

			rc, out = cli("h", "host-gone", "--host", key["a"])
			if rc or "taken out for all your devices" not in out:
				raise failed("e: host-gone of A at H said %d %r" % (rc, out))
			print("livecheck: e: A's key out at H, the stolen one with it")
		except (failed, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a join refused said at once; a restore beside a thief, and the way out, lose nothing")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
