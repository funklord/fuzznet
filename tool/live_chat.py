#!/usr/bin/env python3
"""1:1 chat, end to end over daemons: sec 689 journey 2.

Run against `make fuzznetd-faults`' daemon, whose rounds FZN_TUNE_PULL_EVERY
makes short. Four stores over loopback, two users of two hosts each: A1, a
root, with A2 joined to it; B1, a root, with B2 joined to it.

    a  A2 and B2 join their users' estates; A1 adds B by B1's card and B1
       grants the request, so every host of each holds the other as a
       contact
    a2 B1 shares a note with A, and both of A's hosts list it, no card
       carried by hand
    b  lines both ways, from every host: A1 and A2 each write to B, B1 and
       B2 each to A. Every host of each user holds all four, and each
       writer's lines end delivered or settled
    b2 a search with a contact (sec 1292): A1's `fetch search with bob` asks B's hosts
       alone; the four lines come back one hit each, merged across the hosts that hold
       them, and the note B shared with A is found by its text where B's private note,
       saying the same, is not
    c  read state across the user's hosts: B1 marks B's conversation read
       through the last line, and B2 reads it read too; A2 does the same
       for A1
    c2 every conversation's unread count in one reply (`list message unread`), a
       read repeated at the line already read publishes nothing (sec 1084)
    c3 every conversation's newest line in one reply (`list message newest`),
       newest first (sec 1136)
    d  nothing owed: every host's `get message owed` comes to `ok 0 0 0`,
       no line held undelivered and none delivered unsettled
    d2 a host killed while a line is in flight: A2 is killed by SIGKILL, as
       a power cut would, B1 writes a line to A, and A2 started again
       holds it; B1 owes nothing once A has it
    d3 a call rings every host of its user: A1 rings B, B1 and B2 both ring; B2
       answers and B1 stops (sec 1071), saying answered elsewhere; declined on one,
       the other says declined elsewhere (sec 1090); A1's history holds both
       calls, and both of B's hold the second declined, not taken elsewhere
       (sec 1984)
    d5 a conversation put away on A1 is away on A2, and back on both when B
       writes; muted on A2 it stays away there; brought back on A1, on both
    d4 typing reaches every host of its user: A1 says it is typing to B, and B1
       and B2 both list A typing (sec 1801)
    e  a contact removed: A1 removes B, and A2 lists B suspended, the
       roster being the user's (sec 489); B2 then writes a line, and no
       host of A's holds it after six rounds. B, never told it was
       removed, keeps the line, owed

`--skew S` runs A2's clock S seconds behind and B1's S ahead, by faketime.
`--loss P` runs every daemon at FZN_FAULT_LOSS=P with one seed per run.

BOUNDED FROM INSIDE as live_estate.py is: one deadline, each daemon in its
own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import argparse
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import ROUND_DONE_RE, command, daemon, expect  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_events import subscriber  # noqa: E402
from live_groups import KEPT_RE, PREKEY_HOST  # noqa: E402
from live_events import subscriber  # noqa: E402
from live_rpc import binary  # noqa: E402
import live_trim  # noqa: E402

# ROUNDS OF TWO SECONDS, the fault build's knob (sec 693).
ROUND_S = "2"
SETTLE_S = "4"
WHO = ("a1", "a2", "b1", "b2")
NAME = {"a": "alice", "b": "bob"}
# A LINE EACH HOST WRITES, its id 32 hex digits naming the writer.
LINE = {"a1": "a1" * 16, "a2": "a2" * 16, "b1": "b1" * 16, "b2": "b2" * 16}


# Four ports a run, in 31010 to 31949.
SLOTS = 235


def free(port):
	"""Whether UDP `port` can be bound now, on every address as the daemon
	binds it."""
	s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	try:
		s.bind(("", port))
		return True
	except OSError:
		return False
	finally:
		s.close()


def main(argv):
	parser = argparse.ArgumentParser(description="1:1 chat over daemons")
	parser.add_argument("fuzznetd", help="a daemon built by make fuzznetd-faults")
	parser.add_argument("--loss", type=int, default=0, help="per cent of datagrams lost")
	parser.add_argument("--skew", type=int, default=0,
	                    help="seconds A2's clock runs behind and B1's ahead, by faketime")
	parser.add_argument("--keep", help="a directory, not yet there, to keep a failed run's logs in")
	args = parser.parse_args(argv[1:])
	skews = {}
	if args.skew:
		if not shutil.which("faketime"):
			print("livecheck: chat SKIPPED -- --skew needs faketime on PATH")
			return 0
		skews = {"a2": "-%ds" % args.skew, "b1": "+%ds" % args.skew}
	settle = 90.0 + 6.0 * args.loss
	live_trim.DEADLINE = time.monotonic() + 600.0 + 20.0 * args.loss

	class run:
		pass

	run.fuzznetd = os.path.abspath(args.fuzznetd)
	run.started = []
	# BELOW THE EPHEMERAL RANGE (32768 up), where a daemon's own client
	# sockets take their ports and could take one of these between runs,
	# as live_erasure.py's are (sec 606); in the gap the other live
	# scripts leave, above fuzzypickles' own (29800 to 31000, which
	# live_fzp.py keeps clear of) and below live_group_hosts.py's (32000).
	# A SLOT ALL FREE, sec 743, from the pid's on: one in 40 runs, three at
	# a time, met its first port held and its daemon could not bind.
	base = None
	for t in range(SLOTS):
		at = 31010 + ((os.getpid() + t) % SLOTS) * 4
		if all(free(at + i) for i in range(len(WHO))):
			base = at
			break
	if base is None:
		raise SystemExit("livecheck: FAILED -- no slot of four free ports in 31010-31949")
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	os.environ["FZN_TUNE_PULL_EVERY"] = ROUND_S
	# A DELIVERED LINE OFFERED AGAIN FOR SETTLEMENT every few seconds rather
	# than hourly, so phase d measures settlement rather than the hour.
	os.environ["FZN_TUNE_SETTLE_EVERY"] = SETTLE_S
	if args.loss:
		os.environ["FZN_FAULT_LOSS"] = str(args.loss)
		os.environ["FZN_FAULT_SEED"] = str(os.getpid())
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}
		keys = {}

		def up(who):
			started[who] = daemon(run, who, dirs[who], socks[who], fake=skews.get(who),
			                      extra=["--udp-port=" + port[who]])
			return started[who]

		def said(who, line):
			return ask(socks[who], line).strip()

		def polled(who, line, test, what):
			until = time.monotonic() + settle
			while True:
				got = said(who, line)
				if test(got):
					return got
				if time.monotonic() > until:
					raise failed("%s: %s answered %r, %s" % (who, line, got, what))
				time.sleep(0.5)

		def back_in_place(who, pid):
			until = time.monotonic() + 30.0
			while time.monotonic() < until:
				try:
					if said(who, "status").startswith("ok "):
						break
				except OSError:
					pass
				time.sleep(0.2)
			else:
				raise failed("%s: the socket did not come back after the join" % who)
			if started[who].proc.poll() is not None or started[who].proc.pid != pid:
				raise failed("%s: did not start again in place after the join" % who)

		def join(who, root):
			"""`who`, a fresh daemon, joins `root`'s estate by a card it answers."""
			os.mkdir(dirs[who])
			up(who)
			got = said(who, "get prekey").split()
			if len(got) != 2 or got[0] != "ok":
				raise failed("%s: get prekey answered %r" % (who, got))
			card = said(root, "add peer %s delegable" % got[1]).split()
			if len(card) != 2 or card[0] != "ok":
				raise failed("%s: add peer for %s answered %r" % (root, who, card))
			path = os.path.join(scratch, "card-" + who)
			with open(path, "w") as f:
				f.write(card[1] + "\n")
			pid = started[who].proc.pid
			joined = said(who, "add join " + path).split()
			if len(joined) != 2 or joined[0] != "ok":
				raise failed("%s: add join answered %r" % (who, joined))
			back_in_place(who, pid)
			polled(who, "list capability", lambda g: "member,1,1,0" in g.split()[2:],
			       "not member held by one hop")
			expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")

		def killed(who):
			"""`who` killed by SIGKILL, no cleanup; under faketime the daemon
			itself, so the wrapper reaps it and clears its files."""
			d = started.pop(who)
			kids = []
			if d.wrapped:
				try:
					with open("/proc/%d/task/%d/children" % (d.proc.pid, d.proc.pid)) as f:
						kids = [int(k) for k in f.read().split()]
				except OSError:
					kids = []
			for pid in kids or [d.proc.pid]:
				try:
					os.kill(pid, signal.SIGKILL)
				except ProcessLookupError:
					pass
			d.proc.wait(timeout=10)

		def other(who):
			return "b" if who[0] == "a" else "a"

		def held(who):
			"""The ids `who` lists in its conversation with the other user."""
			got = said(who, "list message " + keys[other(who)]).split()
			if not got or got[0] != "ok":
				raise failed("%s: list message answered %r" % (who, got))
			return {f.split(",")[2]: f.split(",")[3:5] for f in got[4:] if f.count(",") >= 8}

		try:
			# a: two estates, and the users contacts.
			for who in ("a1", "b1"):
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], skews.get(who))
				up(who).wait_for(ROUND_DONE_RE, "%s's first round" % who.upper())
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")
				keys[who[0]] = said(who, "get prekey").split()[1][PREKEY_HOST]
			join("a2", "a1")
			join("b2", "b1")
			card = said("b1", "get card " + NAME["b"])
			if not card.startswith("ok FZC1:"):
				raise failed("a: B1's get card answered %r" % card)
			# NAMED BY THE ASKER, sec 825: A1 names its user to B, and B1
			# lists the request under that name, with where A1 says it is.
			got = said("a1", "add contact %s %s as %s" % (NAME["b"], card.split(" ", 1)[1],
			                                             NAME["a"]))
			if got != "ok " + keys["b"]:
				raise failed("a: A1's add contact answered %r" % got)
			started["b1"].wait_for(KEPT_RE, "B1 keeping A's request", within=settle)
			listed = said("b1", "list request")
			row = [e for e in listed.split()[2:] if e.startswith(keys["a"] + ",")]
			if (not row or row[0].split(",")[1] != NAME["a"]
			        or row[0].split(",")[3] != "127.0.0.1:" + port["a1"]):
				raise failed("a: B1 lists A's request as %r, not named %s and at A1's address"
				             % (listed[:300], NAME["a"]))
			# TOLD WHEN ANSWERED, sec 825: a client counting B1's waiting
			# requests hears the grant another client makes, as it heard the
			# request come.
			watcher = subscriber(socks["b1"], "b1 events")
			try:
				if watcher.first != "ok events":
					raise failed("a: B1's get events answered %r" % watcher.first)
				expect(socks["b1"], "b1", "grant request %s %s" % (keys["a"], NAME["a"]),
				       "ok")
				for _ in range(32):
					heard = watcher.line()
					if heard == "event request " + keys["a"]:
						break
					if heard is None:
						raise failed("a: B1's subscriber was hung up on before the grant's "
						             "event")
				else:
					raise failed("a: no event request after B1 granted A's request")
			finally:
				watcher.close()
			for who in WHO:
				polled(who, "list contact", lambda g, who=who: keys[other(who)] in g,
				       "without the other user as a contact")
			print("livecheck: a: A2 and B2 joined their users' estates, and A and B are "
			      "contacts on all four hosts")

			# a2: A NOTE SHARED WITH A CONTACT REACHES IT, sec 826, with no card
			# carried by hand: both of A's hosts ask B's what B shares with A.
			shared = said("b1", "add note top shared-by-bob")
			if not shared.startswith("ok "):
				raise failed("a2: B1's add note answered %r" % shared)
			shared = shared.split()[1]
			expect(socks["b1"], "b1", "add share %s %s" % (shared, NAME["a"]), "ok")
			for who in ("a1", "a2"):
				polled(who, "list shared %s top" % NAME["b"], lambda g: shared in g,
				       "without the note B shared with A")
			print("livecheck: a2: a note B shared with A reached both of A's hosts")

			# b: lines both ways, from every host.
			for who in WHO:
				expect(socks[who], who, "add message %s out %s from%%20%s"
				       % (keys[other(who)], LINE[who], who), "ok")
			for who in WHO:
				try:
					polled(who, "list message " + keys[other(who)],
					       lambda g: all(LINE[w] in g for w in WHO), "without all four lines")
				except failed as e:
					seen = {w: (said(w, "list offset"), said(w, "list clock")) for w in WHO}
					raise failed("%s; offsets and clocks: %r" % (e, seen))
			for who in WHO:
				got = held(who)
				state = got.get(LINE[who])
				if not state or state[0] != "out":
					raise failed("b: %s holds its own line as %r" % (who, state))
				polled(who, "list message " + keys[other(who)],
				       lambda g, who=who: held(who).get(LINE[who], ["", ""])[1]
				       in ("delivered", "settled"),
				       "its own line neither delivered nor settled")
			print("livecheck: b: four lines, one from each host, held on all four and each "
			      "delivered")

			# b2: A SEARCH WITH A CONTACT, sec 1292: asked of B's hosts alone,
			# each answering what A reads there.
			expect(socks["b1"], "b1", "set note %s text a heron overhead" % shared, "ok")
			private = said("b1", "add note top bob-private")
			if not private.startswith("ok "):
				raise failed("b2: B1's add note answered %r" % private)
			private = private.split()[1]
			expect(socks["b1"], "b1", "set note %s text a heron at home" % private, "ok")

			def searched(words):
				"""A1's search with bob for `words`, once every host asked answered:
				the rows."""
				asked = said("a1", "fetch search with %s %s" % (NAME["b"], words)).split()
				if len(asked) != 3 or asked[0] != "ok" or asked[1] == "0" or asked[2] == "0":
					raise failed("b2: fetch search with %s %s answered %r"
					             % (NAME["b"], words, asked))
				got = polled("a1", "get search",
				             lambda g: len(g.split()) >= 6 and g.split()[4] == asked[1],
				             "without every one of B's hosts answering").split()
				if got[5] != "0":
					raise failed("b2: %s of B's hosts late or refused: %r" % (got[5], got[:6]))
				return got[6:]

			rows = searched("from")
			lines = [r for r in rows if r.startswith("lines,")]
			if len(rows) != 4 or len(lines) != 4:
				raise failed("b2: a search with bob for the lines found %r" % rows)
			# A FILTER CARRIED TO THE OTHER USER'S HOSTS, sec 1319: by who
			# wrote a line, the same on every host -- A1's own run and B's
			# hosts alike find the two B's hosts wrote and neither of A's.
			rows = searched("where from=%s from" % keys["b"])
			if sorted(r.rsplit(",", 1)[-1] for r in rows) != ["from%20b1", "from%20b2"]:
				raise failed("b2: a search with bob where from=B found %r" % rows)
			rows = searched("heron")
			if [r.split(",")[:2] for r in rows] != [["notes", shared]]:
				raise failed("b2: a search with bob for the heron found %r, not the shared note "
				             "alone" % rows)
			print("livecheck: b2: a search with bob asked B's hosts; four lines once each, "
			      "B's own alone by a filter, and the shared note and not the private one")

			# c: read state across the user's hosts.
			for reader, peer in (("b1", "b2"), ("a2", "a1")):
				last = said(reader, "list message " + keys[other(reader)]).split()[4].split(",")[2]
				expect(socks[reader], reader, "set message %s read %s"
				       % (keys[other(reader)], last), "ok")
				for who in (reader, peer):
					try:
						polled(who, "get message %s unread" % keys[other(who)],
						       lambda g: g.split()[1:2] == ["0"],
						       "not read through, after %s read it" % reader)
					except failed as e:
						order = {w: [f.split(",")[2][:4] for f in
						             said(w, "list message " + keys[other(w)]).split()[4:]]
						         for w in (reader, peer)}
						raise failed("%s; %s read through %s; newest first, %r"
						             % (e, reader, last[:4], order))
			print("livecheck: c: B1's read and A2's reached the other host of each user")

			# c2: READ STATE AS A CLIENT ASKS IT, sec 1084. Every conversation's
			# unread count in one reply; a read repeated at the line already read
			# publishes nothing, where a new read does.
			got = said("b1", "list message unread").split()
			rows = {r.split(",")[0]: r.split(",")[1:] for r in got[4:]}
			if got[:1] != ["ok"] or len(got) < 4 or int(got[1]) < 1 or got[2] != "0" \
			   or int(got[3]) != len(got) - 4 or rows.get(keys["a"]) != ["0", "0"]:
				raise failed("c2: B1's list message unread answered %r" % got)
			last = said("b1", "list message " + keys["a"]).split()[4].split(",")[2]
			heard = subscriber(socks["b1"], "b1's events")
			try:
				# THE SAME EVENT HAS OTHER SOURCES, so one quiet window is asked
				# for in three: a line refiled by a reconcile or a mark absorbed
				# from B2 publishes `event message KEY` too, and a run once saw
				# one land in the window beside an absorb's `event message -`.
				# A read that publishes does so every time, so a fault fails all
				# three; traffic that happens to arrive does not.
				seen = []
				for attempt in range(3):
					quiet_by = time.monotonic() + 15.0
					while heard.lines_within(2.0) and time.monotonic() < quiet_by:
						pass
					expect(socks["b1"], "b1", "set message %s read %s" % (keys["a"], last),
					       "ok unchanged")
					told = [l for l in heard.lines_within(3.0)
					        if l == "event message " + keys["a"]]
					if not told:
						break
					seen.append(told)
				else:
					raise failed("c2: a read at the line already read was published, "
					             "three times of three: %r" % seen)
				expect(socks["a1"], "a1", "add message %s out %s c2%%20line" % (keys["b"], "c2" * 16),
				       "ok")
				polled("b1", "get message %s unread" % keys["a"], lambda g: g.split()[1:2] == ["1"],
				       "not one unread after A1's new line")
				told = [l for l in heard.lines_within(3.0) if l.startswith("event message")]
				if not told:
					raise failed("c2: A1's new line at B1 published nothing")
			finally:
				heard.close()
			got = said("b1", "list message unread").split()
			if dict((r.split(",")[0], r.split(",")[1]) for r in got[4:]).get(keys["a"]) != "1":
				raise failed("c2: B1's list message unread after A1's line answered %r" % got)
			print("livecheck: c2: B1 listed every conversation's unread, a read repeated was not "
			      "published, and A1's next line was counted")

			# c3: EVERY CONVERSATION'S NEWEST LINE IN ONE REPLY, sec 1136: A's
			# conversation first at B1, its newest A1's c2 line, in, as text.
			got = said("b1", "list message newest").split()
			first = got[4].split(",", 5) if len(got) > 4 else []
			if got[:1] != ["ok"] or int(got[1]) < 1 or got[2] != "0" \
			   or first[:1] != [keys["a"]] or first[2:5] != ["in", "-", "text"] \
			   or first[5:] != ["c2%20line"]:
				raise failed("c3: B1's list message newest answered %r" % got[:6])
			print("livecheck: c3: B1 listed every conversation's newest line, A1's first")

			# c4: THE STICKERS A USER SENT LATELY, sec 1317: three sticker lines
			# from A1, one sticker twice with different words; A2, which wrote
			# none of them, lists two, newest first, each once -- the lines are
			# carried to every host of the user -- in text and in bytes.
			pack = "5a" * 32
			for line in ("fzn:sticker/%s/%s/4096/7%%20waving" % (pack, "6b" * 32),
			             "fzn:sticker/%s/%s/4096/9%%20dancing" % (pack, "6b" * 32),
			             "fzn:sticker/%s/%s/4096/7:hi%%20waving" % (pack, "6b" * 32)):
				expect(socks["a1"], "a1", "add message %s out %s %s"
				       % (keys["b"], os.urandom(16).hex(), line), "ok")
				time.sleep(0.01)
			want = ["%s,7,waving" % pack, "%s,9,dancing" % pack]
			polled("a2", "list sticker recent", lambda g: g.split() == ["ok", "2", "0"] + want,
			       "not the two stickers A1 sent, newest first, each once")
			got = binary(socks["a2"], bytes([0x16, 0x8C]))
			rows = [(m[2:34].hex(), int.from_bytes(m[34:42], "big"), m[43:43 + m[42]].decode())
			        for m in got[:-1] if m[:2] == bytes([0x16, 0x8D])]
			if rows != [(pack, 7, "waving"), (pack, 9, "dancing")] or got[-1][:2] != bytes([0x13, 0]):
				raise failed("c4: A2's recent stickers in binary answered %r" % got)
			print("livecheck: c4: A2 listed the stickers A1 sent, newest first and each once, "
			      "in text and in binary")

			# d: nothing owed anywhere.
			for who in WHO:
				polled(who, "get message owed", lambda g: g.split()[1:3] == ["0", "0"],
				       "still owing lines")
			print("livecheck: d: no host owes a line, held or unsettled")

			# d2: A2 killed with a line on its way; started again, it has it.
			killed("a2")
			late = "d2" * 16
			expect(socks["b1"], "b1", "add message %s out %s while%%20a2%%20down"
			       % (keys["a"], late), "ok")
			time.sleep(2 * int(ROUND_S))
			up("a2")
			for who in ("a1", "a2"):
				polled(who, "list message " + keys["b"], lambda g: late in g,
				       "without B1's line written while A2 was down")
			polled("b1", "get message owed", lambda g: g.split()[1:3] == ["0", "0"],
			       "still owing the line once A has it")
			print("livecheck: d2: A2 killed while B1's line was on its way; started again, "
			      "both of A's hosts hold it, and B1 owes nothing")

			# d3: A CALL RINGS EVERY HOST OF ITS USER, sec 1071: A1 rings B, and B1
			# and B2 both hold it ringing in; B2 answers, A1 holds it up, and B1
			# stops ringing -- where one host of B's rang, the first listed.
			def calls(who):
				got = said(who, "list call").split()
				return {r.split(",")[0]: r.split(",")[1] for r in got[2:]} if got[:1] == ["ok"] else {}
			rung = said("a1", "add call %s audio" % NAME["b"]).split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("d3: A1's add call answered %r" % rung)
			for who in ("b1", "b2"):
				polled(who, "list call", lambda g: "%s,ringing-in" % rung[1] in g,
				       "never ringing in with A's call")
			expect(socks["b2"], "b2", "set call %s answer" % rung[1], "ok")
			polled("a1", "list call", lambda g: "%s,up" % rung[1] in g, "never holding the call up")
			polled("b1", "list call", lambda g: rung[1] not in g, "still ringing once B2 answered")
			# AND B1 SAYS WHY, sec 1090: answered on another of B's hosts, no missed call.
			got = said("b1", "get call %s" % rung[1]).strip()
			if got != "ok ended answered-elsewhere":
				raise failed("d3: B1's get call answered %r, not answered elsewhere" % got)
			expect(socks["a1"], "a1", "set call %s hangup" % rung[1], "ok")
			polled("b2", "list call", lambda g: rung[1] not in g, "holding the call A1 hung up")
			# KEPT AT THE CALLER, sec 1984: B's two hosts are two participants of
			# one user, and the call is still one with B -- counted as several,
			# A1's history held nothing of a call B had answered.
			answered = rung[1]
			polled("a1", "list call history " + NAME["b"],
			       lambda g: "%s,out,1,answered," % answered in g,
			       "not holding the call to B's two hosts as answered")
			# AND DECLINED ON ONE, declined on the other, said so, sec 1090.
			rung = said("a1", "add call %s audio" % NAME["b"]).split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("d3: A1's second add call answered %r" % rung)
			for who in ("b1", "b2"):
				polled(who, "list call", lambda g: "%s,ringing-in" % rung[1] in g,
				       "never ringing in with A's second call")
			expect(socks["b1"], "b1", "set call %s decline" % rung[1], "ok")
			polled("b2", "list call", lambda g: rung[1] not in g, "still ringing once B1 declined")
			got = said("b2", "get call %s" % rung[1]).strip()
			if got != "ok ended declined-elsewhere":
				raise failed("d3: B2's get call answered %r, not declined elsewhere" % got)
			# AND KEPT AS DECLINED ON BOTH, sec 1984: turned away on B1 is B's own
			# decline; B2 kept it as taken elsewhere, its first record standing
			# over B1's. Read once B1's own record is held there too.
			declined = rung[1]
			polled("a1", "list call history " + NAME["b"], lambda g: "%s,out,1,declined," % declined in g,
			       "not holding the second call as declined")
			for who in ("b1", "b2"):
				polled(who, "list call history " + NAME["a"], lambda g: ("%s,in," % declined) in g,
				       "not holding the second call")
			time.sleep(10.0)
			for who in ("b1", "b2"):
				got = said(who, "list call history " + NAME["a"])
				if "%s,in,1,declined," % declined not in got:
					raise failed("d3: %s's history of the call B1 declined is %r, not declined"
					             % (who.upper(), got))
			print("livecheck: d3: A1's call rang both of B's hosts; B2 answered, B1 stopped "
			      "ringing, answered elsewhere; a second, declined on B1, ended declined "
			      "elsewhere on B2; A1 keeps both, and B's hosts keep the second declined")

			# d4: TYPING REACHES EVERY HOST OF ITS USER, sec 1801: A1 says it is
			# typing to B, and B1 and B2 both list A typing. Said to one host
			# alone, the other never showed it (fuzzypickles, 20261212T2339Z).
			for _ in range(3):
				got = said("a1", "add typing %s" % keys["b"]).strip()
				if got not in ("ok said", "ok asked"):
					raise failed("d4: A1's add typing answered %r" % got)
				time.sleep(2.0)
			for who in ("b1", "b2"):
				polled(who, "list typing", lambda g: keys["a"] in g.split()[3:], "never listed A typing")
			if said("a1", "add typing %s stopped" % keys["b"]).strip() not in ("ok said", "ok asked"):
				raise failed("d4: A1's stop was not said")
			print("livecheck: d4: A1's typing reached both of B's hosts")

			# d5: PUT AWAY ON ONE OF A'S HOSTS, away on the other, sec 2168; back
			# on both when B says something, whichever host it came to; muted on
			# A2, it stays away there and not on A1; brought back on A1, on both.
			short = keys["b"][:48]
			def put_away(who, want, what):
				polled(who, "list away", lambda g: g.split() == (["ok", "1", "0", short] if want else ["ok", "0", "0"]),
				       what)
			def b_says(ident, text):
				expect(socks["b1"], "b1", "add message %s out %s %s" % (keys["a"], ident, text), "ok")
				for who in ("a1", "a2"):
					polled(who, "list message " + keys["b"], lambda g: ident in g, "never held B's line")
			expect(socks["a2"], "a2", "set setting host message/pin/%s on" % short, "ok")
			polled("a1", "list pinned", lambda g: g.split() == ["ok", "1", "0", short], "never at the top on A1")
			expect(socks["a1"], "a1", "set away " + keys["b"], "ok")
			put_away("a1", 1, "put away and not so on A1")
			put_away("a2", 1, "put away on A1 and never on A2")
			if said("a2", "list pinned") != "ok 0 0":
				raise failed("d5: put away on A1, B is at the top on A2: %r" % said("a2", "list pinned"))
			b_says("d5" * 16, "anybody%20there")
			put_away("a1", 0, "still away on A1 after B's line")
			put_away("a2", 0, "still away on A2 after B's line")
			# NOT AT THE TOP TOO: putting it away took it down, on both.
			for who in ("a1", "a2"):
				if said(who, "list pinned") != "ok 0 0":
					raise failed("d5: back, and at the top on %s: %r" % (who.upper(), said(who, "list pinned")))
			expect(socks["a2"], "a2", "set away " + keys["b"], "ok")
			expect(socks["a2"], "a2", "set setting host message/mute/%s on" % short, "ok")
			put_away("a1", 1, "put away on A2 and never on A1")
			b_says("d6" * 16, "and%20now")
			put_away("a1", 0, "still away on A1 after B's second line")
			if said("a2", "list away").split() != ["ok", "1", "0", short]:
				raise failed("d5: muted on A2, it came back: %r" % said("a2", "list away"))
			expect(socks["a1"], "a1", "remove away " + keys["b"], "ok")
			put_away("a2", 0, "brought back on A1 and never on A2")
			expect(socks["a2"], "a2", "remove setting host message/mute/" + short, "ok")
			print("livecheck: d5: put away on one of A's hosts, away on both until B wrote; muted on one, it stayed there")

			# d6: WHAT A PERSON SAYS OF A CONVERSATION FOLLOWS THEM, sec 2180: at the
			# top, unread and muted, said and lifted on either host and so on both,
			# the later word standing though A2's clock is not A1's; a mute of one
			# device stays there, and one told to be heard is; what a device marked
			# lost here said counts for nothing until it is found.
			def marked(what, noun, a1, a2):
				for who, on in (("a1", a1), ("a2", a2)):
					polled(who, "list " + noun, lambda g: g.split() == (["ok", "1", "0", short] if on else ["ok", "0", "0"]),
					       "d6 to d9: " + what)
			for noun, part in (("pinned", "pin"), ("marked", "unread")):
				mark = "message/%s/%s" % (part, short)
				for who, line, on in (("a1", "set setting host %s on", 1), ("a2", "remove setting host %s", 0),
				                      ("a2", "set setting host %s on", 1), ("a1", "remove setting host %s", 0),
				                      ("a1", "set setting host %s on", 1), ("a2", "set setting host %s off", 0)):
					expect(socks[who], who, line % mark, "ok")
					marked("%r on %s" % (line % part, who.upper()), noun, on, on)
			own = "message/mute/" + short
			for who, line, a1, a2, here in (("a2", "set mute %s for 3600" % short, 1, 1, ()),
			                                ("a2", "remove setting host " + own, 1, 0, ()),
			                                ("a1", "remove mute " + short, 0, 0, ()),
			                                ("a1", "set mute " + short, 1, 1, ()),
			                                ("a2", "remove mute " + short, 0, 0, ()),
			                                ("a2", "set setting host %s on" % own, 0, 1, ("a2",)),
			                                ("a1", "set mute " + short, 1, 1, ()),
			                                ("a1", "remove mute " + short, 0, 1, ("a2",)),
			                                ("a2", "remove mute " + short, 0, 0, ())):
				expect(socks[who], who, line, "ok")
				marked("%r on %s" % (line, who.upper()), "muted", a1, a2)
				marked("%r on %s, by its own" % (line, who.upper()), "muted-here", "a1" in here, "a2" in here)
			print("livecheck: d6: at the top, unread and muted on either of A's hosts and so on both; muted on one alone")

			# THE HOLE sec 2168 left: A2, off while B's line brought B back on A1 and
			# A1 let that line go, never held it, and has B back too.
			expect(socks["a1"], "a1", "set away " + keys["b"], "ok")
			put_away("a2", 1, "put away on A1 and never on A2")
			started["a2"].stop()
			ident = "d7" * 16
			expect(socks["b1"], "b1", "add message %s out %s for%%20a%%20moment" % (keys["a"], ident), "ok")
			polled("a1", "list message " + keys["b"], lambda g: ident in g, "never held B's line")
			expect(socks["a1"], "a1", "remove message %s here in %s" % (keys["b"], ident), "ok")
			put_away("a1", 0, "away again on A1 once the line that brought it back was let go")
			up("a2")
			put_away("a2", 0, "still away on A2, which never held the line that brought it back")
			if ident in said("a2", "list message " + keys["b"]):
				raise failed("d7: the line let go on A1 is on A2")
			print("livecheck: d7: brought back by a line one host never held, away on neither")

			# d9: AT THE TOP ON A1 AND PUT AWAY ON A2, neither knowing of the other: away,
			# and not at the top too; and at the top once B's line has it back.
			started["a2"].stop()
			expect(socks["a1"], "a1", "set setting host message/pin/%s on" % short, "ok")
			started["a1"].stop()
			up("a2")
			expect(socks["a2"], "a2", "set away " + keys["b"], "ok")
			if said("a2", "list pinned") != "ok 0 0":
				raise failed("d9: fixture: A2 knew of A1's pin")
			up("a1")
			put_away("a1", 1, "never put away on A1")
			polled("a2", "get setting host=%s message/pin/%s" % (said("a1", "get identity").split()[1], short),
			       lambda g: g.endswith(" on"), "never heard of A1's pin")
			for who in ("a1", "a2"):
				if said(who, "list pinned") != "ok 0 0":
					raise failed("d9: put away, and at the top on %s" % who.upper())
			b_says("d9" * 16, "back%20again")
			marked("back by B's line", "pinned", 1, 1)
			expect(socks["a1"], "a1", "remove setting host message/pin/" + short, "ok")
			marked("let go on A1", "pinned", 0, 0)
			print("livecheck: d9: put away on one, at the top on the other, neither knowing: away, then at the top")

			# d8: A2 LOST: what it said last is not A1's to follow; found, it is.
			# A1'S OWN LAST WORD of the unread mark is that there is none: without A2's, that stands.
			for line in ("set setting host message/unread/%s on", "remove setting host message/unread/%s"):
				expect(socks["a1"], "a1", line % short, "ok")
				marked("said by A1 itself", "marked", line[0] == "s", line[0] == "s")
			for line in ("set setting host message/pin/%s on" % short, "set mute " + short, "set away " + keys["b"],
			             "set setting host message/unread/%s on" % short):
				expect(socks["a2"], "a2", line, "ok")
			nouns = ("away", "marked", "muted")
			for noun in nouns:
				marked("said on A2", noun, 1, 1)
			a2 = said("a2", "get identity").split()[1]
			got = said("a1", "add lost %s none" % a2)
			if not got.startswith("ok"):
				raise failed("d8: A1 answered %r of A2 lost or found" % got)
			for noun in nouns:
				polled("a1", "list " + noun, lambda g: g.split() == ["ok", "0", "0"], "d8: said by A2, which is lost")
			got = said("a1", "remove lost " + a2)
			if not got.startswith("ok"):
				raise failed("d8: A1 answered %r of A2 lost or found" % got)
			for noun in nouns:
				polled("a1", "list " + noun, lambda g: short in g.split(), "d8: said by A2, which was found")
			for line in ("remove away " + keys["b"], "remove mute " + short, "remove setting host message/unread/" + short):
				expect(socks["a1"], "a1", line, "ok")
			for noun in nouns:
				marked("lifted on A1", noun, 0, 0)
			print("livecheck: d8: what a device said counts for nothing while it is marked lost")

			# e: B removed by A; nothing of B's after reaches A.
			expect(socks["a1"], "a1", "remove contact " + NAME["b"], "ok")
			# NOT ACTIVE at A2: B marked suspended or retired, or gone from the
			# listing with the name A1 forgot.
			def b_inactive(g):
				rows = [r for r in g.split()[3:] if keys["b"] in r]
				return not rows or all(r.endswith((",suspended", ",retired", ",absent"))
				                       for r in rows)
			polled("a2", "list contact", b_inactive, "with B still active")
			after = "e1" * 16
			expect(socks["b2"], "b2", "add message %s out %s after%%20removal"
			       % (keys["a"], after), "ok")
			time.sleep(6 * int(ROUND_S) + 2.0)
			for who in ("a1", "a2"):
				got = said(who, "list message " + keys["b"])
				if after in got:
					raise failed("e: %s holds B2's line written after A removed B: %r"
					             % (who, got))
			owed = said("b2", "get message owed").split()
			if owed[1:2] != ["1"]:
				raise failed("e: B2's line to A, removed, is not held as owed: %r" % owed)
			print("livecheck: e: A removed B, A2 lists B suspended, and B2's later line "
			      "reached no host of A's; B2 holds it owed")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			if args.keep:
				shutil.copytree(scratch, args.keep, symlinks=True,
				                ignore=shutil.ignore_patterns("a1", "a2", "b1", "b2"))
				print("livecheck: the run's logs kept in %s" % args.keep)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-8:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		except Exception:
			print("livecheck: FAILED -- %s" % traceback.format_exc().strip().replace("\n", " | "))
			return 1
		finally:
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						# STILL OUR CHILD, sec 741: a reaped daemon's pid, handed to
						# another run's daemon of the same binary, is not this run's.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: 1:1 chat across two users of two hosts, at %d per cent loss" % args.loss)
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
