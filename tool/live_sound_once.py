#!/usr/bin/env python3
"""A file several hosts hold is listened to by one of them: sec 2213.

Four stores over loopback: R a root and three members joined to it. Every host that held a
file decoded it, printed it and said the same of it, and asked AcoustID after it. Run against
`make fuzznetd-faults`' daemon, whose rounds, passes and turns are made short.

    a  FILES pictures put on each of the four, and then called pictures by one: each is
       printed once, by its first holder in `list responsible`'s order, and every host counts
       all of them printed (`get duplicates`)
    b  MORE put on all four, and one of the four killed before they are called pictures: its own
       are printed by the next, once each, and not before a turn has gone by
    c  asked for one all hold (`add sound`), a host that is not its first answers that it queued
       none; one that alone holds a file queues it and prints it at once
    d  the host that printed some of a's is taken out of the estate: what it said of how they
       look counts no more, and one of the others prints them again

Against a daemon where each host listens for itself, phase a counts four of each.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses: one deadline,
each daemon in its own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 420.0
FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "media", "test", "fixture")
FILES, MORE = 12, 10
TURN_S = 20
TUNES = {"FZN_TUNE_PULL_EVERY": "2", "FZN_TUNE_SOUND_SWEEP_S": "1", "FZN_TUNE_SOUND_SETTLE_MS": "3000",
         "FZN_TUNE_SOUND_TURN_MS": str(TURN_S * 1000), "FZN_TUNE_LATELY_READ_MS": "1000"}


def main(argv):
	if len(argv) != 2:
		print("usage: live_sound_once.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ.update(TUNES)
	who = ["r", "m1", "m2", "m3"]
	base = free_slot(41000, 64, 30, len(who))
	port = {k: base + i for i, k in enumerate(who)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started, keys = {}, {}

		def rows(k, root):
			"""The live claims of `root` as `k` lists them: [(name, value, issuer's sixteen digits)]."""
			out, at = [], 0
			while True:
				words = ask(socks[k], "list catalog %s %d" % (root, at)).split()
				if len(words) < 3 or words[0] != "ok":
					raise failed("%s: list catalog answered %r" % (k, words))
				out += [tuple(w.split(",")[1:4]) for w in words[3:]]
				at += len(words) - 3
				if at >= int(words[1]) or len(words) == 3:
					return out

		def printers(k, root):
			return sorted(i for name, _, i in rows(k, root) if name == "printed")

		def until(what, test, wait):
			end = time.monotonic() + wait
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.3)

		def put(k, name):
			"""One picture of its own bytes put on `k`, named, and of no kind yet."""
			with open(os.path.join(FIXTURE, "photo.jpg"), "rb") as f:
				data = f.read()
			path = os.path.join(scratch, name)
			with open(path, "wb") as f:
				f.write(data + name.encode())
			said = ask(socks[k], "put file " + path).split()
			if said[0] != "ok":
				raise failed("%s: put file answered %r" % (k, said))
			expect(socks[k], k, "add catalog %s name %s" % (said[1][:64], name), "ok")
			return said[1][:64]

		def held_by_all(roots):
			until(lambda: "not every host lists each file's %d holders: %r"
			      % (len(who), {k: [[(n, i[:4]) for n, _, i in rows(k, r)] for r in roots[:2]] for k in who}),
			      lambda: all(len([1 for n, _, _ in rows(k, r) if n == "name"]) == len(who) for k in who for r in roots),
			      60.0)

		def order(k, root):
			"""The hosts in the order they answer for `root`: sixteen digits each."""
			word = "".join("%%%s" % root[i:i + 2] for i in range(0, 64, 2))
			return [h[:16] for h in ask(socks[k], "list responsible " + word).split()[5:]]

		def counted(k):
			return ask(socks[k], "get duplicates").split()[1:3]

		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			for k in who[1:]:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				keys[k] = prekey[4:68]
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey, "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in who:
				extra = ["--udp-port=%d" % port[k]]
				if k != "r":
					extra += ["--root-at", "127.0.0.1", str(port["r"])]
				os.environ["FZN_MACHINE_ID"] = "machine-of-" + k
				started[k] = daemon(run, k, dirs[k], socks[k], extra=extra)
			for k in who:
				until("%s: not answering" % k, lambda: ask(socks[k], "status").startswith("ok "), 30.0)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")
				# EVERY HOST KEEPS THE WHOLE LIBRARY, so each comes to hold what R puts.
				expect(socks[k], k, "set setting host library/keep all", "ok")
			keys["r"] = ask(socks["r"], "get identity").split()[1]
			name_of = {keys[k][:16]: k for k in who}
			if ask(socks["r"], "add sound from 0").startswith("error this host was built with no decoder"):
				print("livecheck: SKIP -- this fuzznetd was built with no decoder (FZN_MEDIA_DECODE=0)")
				return 0

			# a: each printed once, by its first.
			first = [put("r", "first-%02d.jpg" % i) for i in range(FILES)]
			held_by_all(first)
			for r in first:
				expect(socks["r"], "r", "add catalog %s kind image/jpeg" % r, "ok")
			until(lambda: "a: not all of %d files are printed at every host: %r" % (FILES, {k: counted(k) for k in who}),
			      lambda: all(counted(k) == [str(FILES), str(FILES)] for k in who), 120.0)
			# LONG ENOUGH for another to have done them too, were it to.
			time.sleep(TURN_S * (len(who) - 1) + 5.0)
			did = {r: printers("r", r) for r in first}
			many = {r[:8]: len(p) for r, p in did.items() if len(p) != 1}
			if many:
				raise failed("a: of %d files %d were printed by more than one host: %r" % (FILES, len(many), many))
			wrong = [r[:8] for r in first if did[r][0] != order("r", r)[0]]
			if wrong:
				raise failed("a: %r were not printed by their first holder" % wrong)
			print("livecheck: a: %d files held by %d hosts printed once each, by %d of the hosts"
			      % (FILES, len(who), len({p[0] for p in did.values()})))

			# c: asked by name of one that is not the first, and of one a host alone holds.
			alone = put("m1", "alone.jpg")
			expect(socks["m1"], "m1", "add catalog %s kind image/jpeg" % alone, "ok")
			said = ask(socks["m1"], "add sound " + alone).split()
			if said[0] != "ok" or (said[1] != "1" and not printers("m1", alone)):
				raise failed("c: a file only m1 holds was not begun at once: %r" % said)
			until("c: a file only one host holds was not printed", lambda: printers("m1", alone) == [keys["m1"][:16]], 20.0)
			more = [put("r", "more-%02d.jpg" % i) for i in range(MORE)]
			held_by_all(more)

			# b: the one with the most of these killed, and then they are called pictures.
			firsts = [order("r", r)[0] for r in more]
			gone = max((k for k in who if k != "r"), key=lambda k: firsts.count(keys[k][:16]))
			theirs = [r for r, h in zip(more, firsts) if h == keys[gone][:16]]
			if not theirs:
				raise failed("b: none of %d files has a member first" % MORE)
			started[gone].stop()
			for r in more:
				expect(socks["r"], "r", "add catalog %s kind image/jpeg" % r, "ok")
			called = time.monotonic()
			second = name_of[order("r", theirs[0])[1]]
			said = ask(socks[second], "add sound " + theirs[0]).split()
			if said[:2] != ["ok", "0"]:
				raise failed("c: %s, not the first of a file, answered %r for it" % (second, said))
			until("b: the files of a host that is gone were never printed by another",
			      lambda: all(printers("r", r) for r in theirs), 90.0)
			took = time.monotonic() - called
			if took < TURN_S - 5:
				raise failed("b: another printed them %.0f s after they came, before a turn had gone by" % took)
			time.sleep(TURN_S * 2 + 5.0)
			bad = {r[:8]: (printers("r", r), order("r", r)) for r in more if len(printers("r", r)) != 1}
			if bad:
				raise failed("b: not printed once each: %r" % bad)
			late = [r[:8] for r in theirs if printers("r", r)[0] != order("r", r)[1]]
			if late:
				raise failed("b: %r were not printed by the next in turn" % late)
			print("livecheck: b: %d of %d files had a host that is gone first: the next printed them, %.0f s after"
			      % (len(theirs), MORE, took))
			print("livecheck: c: one that is not the first queued none; a file one host holds was printed at once")

			# d: taken out, what it said of how a file looks is nobody's word.
			mine = [r for r in first if did[r] == [keys[gone][:16]]]
			if not mine:
				mine = [r for r in first if did[r][0] != keys["r"][:16]][:1]
				gone = name_of[did[mine[0]][0]]
			if not ask(socks["r"], "revoke peer " + keys[gone]).startswith("ok"):
				raise failed("d: R would not take %s out" % gone)
			others = [k for k in who if k != gone and started[k].proc.poll() is None]
			until(lambda: "d: %s taken out, its word still stands for %r" % (gone, [printers("r", r) for r in mine]),
			      lambda: all(printers(k, r) and keys[gone][:16] not in printers(k, r) for k in others for r in mine), 100.0)
			print("livecheck: d: %s taken out, the %d it had printed were printed again by another" % (gone, len(mine)))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-8:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a file several hosts hold is listened to by one of them")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
