#!/usr/bin/env python3
"""One thing that will not go holds up nothing else: `make livecheck`, sec 2440.

R is a root with M and N joined to it; X a host of its own, a contact of R's.

    a  N asks one host at a time which has a file (FZN_TUNE_FETCH_PEERS): one file is at R
       alone and one at M alone, and both come to N, asked for after six that nobody has
    b  two large files at R, a turn of a millisecond (FZN_TUNE_FETCH_TURN_MS): neither keeps
       N from the other, and both come whole
    c  X was made by a machine set apart with a code already used in front of what it is to
       be told: the code is struck out, and its address and name are told
    d  a group line of R's whose epoch's secret is not there (FZN_FAULT_REFUSE group.epoch):
       the line after it goes to X, and once the secret is there the first goes too

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 500.0
WHO = ("r", "m", "n", "x")
LARGE = 12 * 1024 * 1024


def main(argv):
	if len(argv) != 2:
		print("usage: live_held_up.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "5"
	base = free_slot(42000, 4, 100, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}
		refusals = os.path.join(scratch, "refusals")

		def up(who, **tunes):
			os.environ["FZN_MACHINE_ID"] = "held-up-" + who
			os.environ.update(tunes)
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			for name in tunes:
				del os.environ[name]

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.25)

		def me(who, word):
			return said(who, "get identity").split()[word]

		def put(who, name, size):
			path = os.path.join(scratch, name)
			with open(path, "wb") as f:
				f.write(os.urandom(size))
			return does(who, "put file " + path).split()[1]

		def whole(who, ref):
			return said(who, "get file " + ref[:64]).split()[4:5] == ["whole"]

		def logged(who, words):
			return [x[-240:] for x in started[who].log().splitlines() if words in x]

		def words(who, name):
			return said(who, "list message " + name)

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who in ("r", "x"):
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
			up("r", FZN_FAULT_REFUSE_FILE=refusals)
			up("m")
			up("n", FZN_TUNE_FETCH_PEERS="1")
			does("r", "set setting host net/address 127.0.0.1 " + port["r"])
			code = {}
			for who in ("m", "n"):
				code[who] = does("r", "add invite delegable").split()[1]
				until("%s's asking was not taken" % who, lambda: said(who, "add join " + code[who]).startswith("ok"), 20.0)
				until("%s never joined" % who, lambda: me(who, 2) == me("r", 2))
				until("%s took no address" % who,
				      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok")

			# a: EACH OF TWO FILES AT ONE HOST ALONE, and one host asked at a time.
			refs = {who: put(who, "of-" + who, 300000) for who in ("r", "m")}
			# AND BEFORE THEM six that nobody has, each to be asked of both hosts first.
			for i in range(6):
				does("n", "fetch file " + os.urandom(32).hex() + refs["r"][64:])
			for ref in refs.values():
				does("n", "fetch file " + ref)
			for who, ref in refs.items():
				until(lambda: "a: the file at %s alone never came to N: %r" % (who, logged("n", "node/files")[-5:]),
				      lambda: whole("n", ref), 120.0)
			print("livecheck: a: a file each of R and M alone has came to N, which asks one host at a time, past six "
			      "that nobody has")

			# b: TWO LARGE ONES, neither waiting until the other is whole.
			started.pop("n").stop()
			up("n", FZN_TUNE_FETCH_TURN_MS="1")
			large = [put("r", "large%d" % i, LARGE) for i in range(2)]
			for ref in large:
				does("n", "fetch file " + ref)
			until(lambda: "b: the two never came whole: %r" % logged("n", "node/files")[-5:],
			      lambda: all(whole("n", ref) for ref in large), 150.0)
			if not logged("n", "is slow, and"):
				raise failed("b: no fetch gave its place to the other: %r" % logged("n", "node/files")[-8:])
			print("livecheck: b: two large files took turns, and both are whole")

			# c: A CODE ALREADY USED first in what a host set apart is to be told.
			for name, text in (("apart", "apart\n"),
			                   ("carry", "add join %s\nset setting host net/address 127.0.0.1 %s\n"
			                             "set setting host host/name attic\n" % (code["m"], port["x"]))):
				with open(os.path.join(dirs["x"], name), "w") as f:
					f.write(text)
				os.chmod(os.path.join(dirs["x"], name), 0o600)
			up("x")
			until(lambda: "c: X was never told its name: %r" % logged("x", "node/apart"),
			      lambda: said("x", "get setting host host/name").endswith(" attic"), 100.0)
			until(lambda: "c: the code is asked for ever: %r" % logged("x", "node/apart"),
			      lambda: logged("x", "did not join the machines it had a code of"), 130.0)
			if me("x", 1) != me("x", 2):
				raise failed("c: X is no host of its own: %r" % said("x", "get identity"))
			print("livecheck: c: a code already used was struck out, and X was told the rest")

			# d: A LINE WITH NO SECRET YET, and one after it.
			card = os.path.join(scratch, "card")
			with open(card, "w") as f:
				f.write(does("r", "get card funk").split(" ", 1)[1])
			does("x", "add contact funk " + card)
			until("d: X's request never came", lambda: me("x", 1) in said("r", "list request"))
			does("r", "grant request %s attic" % me("x", 1))
			until("d: X never had funk", lambda: me("r", 2) in said("x", "list contact"))
			group = does("r", "add group walk").split()[1]
			does("r", "add member walk attic")
			does("r", "add message @walk out %s line-nought" % os.urandom(16).hex())
			until("d: X never had the group's first line", lambda: "line-nought" in words("x", group), 150.0)
			with open(refusals, "w") as f:
				f.write("group.epoch\n")
			does("r", "add message @walk out %s line-without-secret" % os.urandom(16).hex())
			time.sleep(2.0)
			does("r", "add message @walk out %s line-after-it" % os.urandom(16).hex())
			until("d: the line after it never reached X", lambda: "line-after-it" in words("x", group), 150.0)
			if "line-without-secret" in words("x", group):
				raise failed("d: the fault refused nothing")
			os.unlink(refusals)
			until("d: the line whose secret came late was sent to nobody", lambda: "line-without-secret" in words("x", group),
			      150.0)
			print("livecheck: d: a group line whose epoch's secret came late was sent, after the one past it")
			print("livecheck: what will not go holds up nothing else: passed")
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
