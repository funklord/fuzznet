#!/usr/bin/env python3
"""A stranger handed the card of a device paired by a second device in charge, sec 1995:
its chain starts at that device's key and not the first's (sec 1937), so a stranger, who
knows no set of the person's, refused the card outright, and a request carrying it.

    python3 tool/live_far_card.py FUZZNETD_WITH_FAULTS

F1 is funk's first host, F2 the next, put in charge, and F4 a device F2 paired (`fuzznetd
--pair --delegable` from F2's store), its chain from F2's key (sec 1937). A host has a chain
from the first key besides wherever one can be found, and none past 8 hops: F4 is started
with the refusal point `card.first-chain` (fault.h), so it hands out what a device that far
from the first does, a chain from F2 alone. S and T are strangers, each the first of their own.

    a  F4's card holds a chain from F2, and none from F1
    b  S is handed F4's card: it takes it on the card's word, asks, and once F4 lets S in,
       holds F4 as funk's -- by the set it asked F4 for, F4 being no device of funk's to it
       before that
    c  F4 asks T by T's card: T takes the request, and once T lets funk in, holds F4 as
       funk's by the same set

`list request` says, beside each, whether its device is shown to be the asker's (sec 2009):
S's request at F4, its card from S's own first key, `theirs`; F4's at T, on its card's word
until T is told funk's set, `word` -- in text and in binary, the row's ON_WORD.

A card whose chain starts at a key the set never had in charge is taken on its word and its
device never kept: `contact_card_test` and `trusted_test` (sec 1927).

Every wait ends: 560 s for the whole, less for each. Daemons are ended by the script and
die with it.
"""

import base64
import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_rpc import binary  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0
WHO = ("f1", "f2", "f4", "s", "t")


def main(argv):
	if len(argv) != 2:
		print("usage: live_far_card.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(52400, 5, 100, 5)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def up(who, extra=()):
			os.environ["FZN_MACHINE_ID"] = "far-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]] + list(extra))

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return time.monotonic()
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.25)

		def does(who, line, want="ok"):
			got = ask(socks[who], line).strip()
			if not got.startswith(want):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def key(who, word=1):
			return ask(socks[who], "get identity").split()[word]

		def address(who):
			line = "set setting host net/address 127.0.0.1 " + port[who]
			try:
				until("%s took no address" % who, lambda: ask(socks[who], line).startswith("ok"), 60.0)
			except failed:
				raise failed("%s took no address: %r" % (who, ask(socks[who], line)))

		def card_grantors(path):
			"""Every place a key of the estate's is named in a card: its owner once, and each
			hop's grantor, as 64 hex digits -- read from the bytes, not trusted to a verb."""
			with open(path) as f:
				text = f.read().strip()
			body = text.split(":", 1)[1]
			raw = base64.b32decode(body + "=" * (-len(body) % 8)).hex()
			return [k for k in (f1, f2) for _ in range(raw.count(k))]

		def whose(who, root):
			"""The fifth field of `list request`'s row from ROOT at WHO: `theirs`, `word`,
			or None where the row has none."""
			rows = [w.split(",") for w in ask(socks[who], "list request").split()[2:]]
			row = [r for r in rows if r[0] == root]
			return row[0][4] if row and len(row[0]) > 4 else None

		def whose_binary(who, root):
			"""The same in binary (CONTACTS requests, sec 1169): the row's last byte but one, ON_WORD,
			as `theirs` or `word`; None where no row is ROOT's."""
			rows = [m for m in binary(socks[who], bytes([0x0B, 0x85])) if m[:2] == bytes([0x0B, 0x86])]
			row = [m for m in rows if m[2:34].hex() == root]
			return None if not row else "word" if row[0][-2] == 1 else "theirs" if row[0][-2] == 0 else repr(row[0])

		def card_of(who, name, path):
			with open(path, "w") as f:
				f.write(does(who, "get card " + name).split(" ", 1)[1])
			return path

		try:
			for who in WHO:
				os.mkdir(dirs[who])
			for who in ("f1", "s", "t"):
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
			for who in ("f1", "f2", "s", "t"):
				up(who)
			for who in ("f1", "s", "t"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			f1 = key("f1")
			code = does("f1", "add invite delegable").split()[1]
			until("f2 never joined f1", lambda: ask(socks["f2"], "add join " + code).startswith("ok"), 20.0)
			until("f2 never joined f1", lambda: key("f2", 2) == f1)
			address("f2")
			f2 = key("f2")
			does("f1", "add root " + f2)
			until("F2 never came to be in charge", lambda: "acting" in ask(socks["f2"], "list root"))

			# a: F4, PAIRED BY F2, its chain from F2's key.
			prekey = command(run, ["--fuzznet-dir=" + dirs["f4"], "--prekey"], None)
			# OFFLINE, as `fuzznetd --pair` pairs: through F2's identity, in charge, so F4's own
			# chain starts at F2 (sec 1937). Its card would still carry one from F1 through
			# F2's grant, as F4 finds it; `card.first-chain` takes that away, as 8 hops would.
			started.pop("f2").stop()
			card = command(run, ["--fuzznet-dir=" + dirs["f2"], "--pair=" + prekey, "--delegable"], None)
			up("f2")
			until("F2 never answered again", lambda: ask(socks["f2"], "status").startswith("ok "), 30.0)
			command(run, ["--fuzznet-dir=" + dirs["f4"], "--accept=" + card, "--join"], None)
			refuse = os.path.join(scratch, "refuse")
			with open(refuse, "w") as f:
				f.write("card.first-chain\n")
			os.environ["FZN_FAULT_REFUSE_FILE"] = refuse
			try:
				up("f4", ["--pull-from", f2, "127.0.0.1", port["f2"]])
			finally:
				del os.environ["FZN_FAULT_REFUSE_FILE"]
			until("F4 never answered", lambda: ask(socks["f4"], "status").startswith("ok "), 30.0)
			if key("f4", 2) != f1:
				raise failed("a: F4 is not of funk's estate: %r" % ask(socks["f4"], "get identity"))
			address("f4")
			f4 = key("f4")
			path = os.path.join(scratch, "f4.card")

			def from_f2_alone():
				grantors = card_grantors(card_of("f4", "funk", path))
				return grantors.count(f1) == 1 and f2 in grantors
			try:
				until("a", from_f2_alone, 90.0)
			except failed:
				grantors = card_grantors(path)
				raise failed("a: F4's card is not a chain from F2 alone: F1 %d time(s), F2 %d"
				             % (grantors.count(f1), grantors.count(f2)))
			print("livecheck: a: F4 paired by F2, and F4's card's chain is from F2")

			# b: S IS HANDED F4's CARD.
			path = card_of("f4", "funk", os.path.join(scratch, "f4.card"))
			got = ask(socks["s"], "add contact funk " + path).strip()
			if not got.startswith("ok"):
				raise failed("b: the stranger refused F4's card: %r" % got)
			until("b: S's request never reached F4", lambda: key("s") in ask(socks["f4"], "list request"), 60.0)
			# S's CARD IS S's OWN KEY'S: shown to be theirs (sec 2009).
			if whose("f4", key("s")) != "theirs" or whose_binary("f4", key("s")) != "theirs":
				raise failed("b: S's request, from its own first key, is not said to be theirs: %r, in binary %r"
				             % (ask(socks["f4"], "list request"), whose_binary("f4", key("s"))))
			does("f4", "grant request %s stranger" % key("s"))
			until("b: S never had F4 as funk's", lambda: f4 in ask(socks["s"], "list device funk"), 140.0)
			print("livecheck: b: a stranger takes the card of a device paired by a second in charge")

			# c: F4 ASKS T BY T's CARD.
			path = card_of("t", "tess", os.path.join(scratch, "t.card"))
			does("f4", "add contact tess " + path)
			until("c: F4's request never reached T", lambda: f1 in ask(socks["t"], "list request"), 60.0)
			# F4 IS ON ITS CARD'S WORD TO T until funk's set says otherwise, and T is told
			# so before granting (sec 2009).
			if whose("t", f1) != "word" or whose_binary("t", f1) != "word":
				raise failed("c: F4's request, its device taken on its card's word, is not said so: %r, in binary %r"
				             % (ask(socks["t"], "list request"), whose_binary("t", f1)))
			print("livecheck: c: T is told F4 is not yet shown to be funk's, in text and binary")
			does("t", "grant request %s funk" % f1)
			until("c: T never had F4 as funk's", lambda: f4 in ask(socks["t"], "list device funk"), 140.0)
			print("livecheck: c: and takes such a device's request")

			# d: A CARD FROM A KEY FUNK'S SET NEVER HAD IN CHARGE, handed out as funk's:
			# T's own key pairs a host and the card names funk's first key as its owner.
			print("livecheck: a device paired by a second in charge, to strangers: passed")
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
