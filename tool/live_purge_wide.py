#!/usr/bin/env python3
"""Emptying the trash in an estate of forty hosts: sec 2088.

    python3 tool/live_purge_wide.py PATH_TO_FUZZNETD

N is the first device of an estate and thirty-nine more join it, each by an invite of its own,
on rounds the fault build makes five seconds. A purge pinned 32 hosts at most, its row counting
them in a u8, so in an estate of more emptying the trash was refused MALFORMED: the note stayed
in the trash for good, and the person was told only that the request was malformed.

    a  every host holds a note N wrote, and at least 33 of them have asked N for its purges, so
       each is a partner N pins (their rows, slot 20, in N's store). N trashes the note and
       empties its trash: it answers "ok 1 1", one purge queued and waiting, held as a head and
       its hosts in pieces of 16 (slot 82). Every host's answer comes in its rounds, and the
       note is gone from all forty

Against a daemon from before this, phase a fails: N answers the emptying with an error.

FZN_LIVE_HOSTS for another size of estate, measured by hand.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses: one deadline,
each daemon in its own process group, and every daemon checked gone.
Exit 0 on a pass, 1 on a failure.
"""

import glob
import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot, port_free  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

HOSTS = int(os.environ.get("FZN_LIVE_HOSTS", "40"))
live_trim.DEADLINE = time.monotonic() + 600.0 + 12.0 * HOSTS
TOP = "0" * 64
# THE PURGE'S OLD BOUND: past it the emptying was refused.
OLD_BOUND = 32


def main(argv):
	if len(argv) != 2:
		print("usage: live_purge_wide.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "5"
	who = ["n"] + ["h%02d" % i for i in range(1, HOSTS)]
	# BELOW THE EPHEMERAL RANGE (32768 up), each host's port taken as it starts: forty
	# daemons' client sockets, a round's siblings each, take ephemeral ports as they run,
	# and two runs in three had the port of a host not yet started so taken (46051 by the
	# eleventh, 46110 by the twenty-ninth). 31400 to 31699 is a block no other script names.
	first = free_slot(31400, 300, 1, 1)
	block = [first]
	port = {}

	def take_port(k):
		at = block[0]
		while not port_free(at):
			at += 1
			if at >= first + 300:
				raise failed("no free port for %s in %d-%d" % (k, first, first + 299))
		port[k] = str(at)
		block[0] = at + 1
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started = {}

		def up(k):
			if k not in port:
				take_port(k)
			os.environ["FZN_MACHINE_ID"] = "purge-wide-" + k
			started[k] = daemon(run, k, dirs[k], socks[k], extra=["--udp-port=" + port[k]])

		def said(k, line):
			return ask(socks[k], line).strip()

		def does(k, line):
			got = said(k, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (k, got[:300], line[:80]))
			return got

		def until(what, test, within):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.5)

		def said_of(k):
			"""The lines of `k`'s log about joining, the last of them."""
			lines = [ln for ln in started[k].log().splitlines() if "join" in ln.lower() or "invite" in ln.lower()]
			return "\n".join(lines[-12:])

		def me(k, word=1):
			return said(k, "get identity").split()[word]

		def holds(k, note):
			got = said(k, "list note " + TOP).split()
			return any(item.split(",")[0] == note for item in got[3:])

		def rows_at_n(slot):
			"""N's rows of `slot` in its store: one file each, `<slot>-<subject>`."""
			return len(glob.glob(os.path.join(dirs["n"], "**", "%d-%s" % (slot, "[0-9a-f]" * 64)),
			                     recursive=True))

		try:
			for k in who:
				os.mkdir(dirs[k])
			command(run, ["--fuzznet-dir=" + dirs["n"], "--new-root"], None)
			up("n")
			does("n", "set setting host net/address 127.0.0.1 " + port["n"])
			for k in who[1:]:
				up(k)
				code = does("n", "add invite delegable").split()[1]
				until("%s's asking was not taken" % k, lambda: said(k, "add join " + code).startswith("ok"), 60.0)
				until(lambda: "%s never joined; it said:\n%s\nN said:\n%s" % (k, said_of(k), said_of("n")),
				      lambda: me(k, 2) == me("n", 2), 180.0)
				until("%s took no address" % k,
				      lambda: said(k, "set setting host net/address 127.0.0.1 " + port[k]) == "ok", 30.0)
			print("livecheck: %d hosts in one estate" % HOSTS)

			# a: the note everywhere, then emptied from N's trash.
			note = does("n", "add note %s Errands" % TOP).split()[1]
			does("n", "set note %s text bread" % note)
			for k in who[1:]:
				until(lambda: "a: %s never had the note" % k, lambda: holds(k, note), 240.0)
			# PARTNERS PAST THE OLD BOUND: hosts that asked N for its purges.
			until(lambda: "a: only %d host(s) became N's partners, not past %d" % (rows_at_n(20), OLD_BOUND),
			      lambda: rows_at_n(20) > OLD_BOUND, 240.0)
			partners = rows_at_n(20)
			does("n", "set note %s trash" % note)
			got = said("n", "remove note trash")
			if got != "ok 1 1":
				raise failed("a: N, among %d partners, answered %r to emptying its trash" % (partners, got[:200]))
			pieces = rows_at_n(82)
			if holds("n", note) or (pieces < (partners + 15) // 16 and rows_at_n(19) > 0):
				raise failed("a: the purge is held in %d piece(s) for %d partners, and N lists the note: %s"
				             % (pieces, partners, holds("n", note)))
			for k in who:
				until(lambda: "a: %s still holds the note emptied; N holds %d purge(s) in %d piece(s)"
				      % (k, rows_at_n(19), rows_at_n(82)),
				      lambda: not holds(k, note) and said(k, "get note %s" % note).startswith("error"), 300.0)
			until(lambda: "a: N still holds %d purge(s) in %d piece(s)" % (rows_at_n(19), rows_at_n(82)),
			      lambda: rows_at_n(19) == 0 and rows_at_n(82) == 0, 120.0)
			print("livecheck: a: N emptied its trash among %d partners, the purge in %d pieces, and the note "
			      "is gone from all %d hosts" % (partners, pieces, HOSTS))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: emptying the trash in an estate of %d hosts" % HOSTS)
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
