"""A call of three, A the hub between B and C: sec 1022.

Three stores over loopback, A a contact of B and of C, each host running throughout.

    a  A rings B and C at once (`add call bea,cy audio`); both hold it ringing in,
       and each is told who else is rung (sec 2054): `list call`'s seventh field
       C's user at B, B's at C, and C's at A beside B as the first rung; and
       `fuzznet call-list` on B says "with ada  also rung: someone else", C
       being no contact of B's; `fuzznet call-watch` on B says
       `ring ID audio ada also +1` (sec 2073). C knows A as "ada also bea",
       and its call-watch quotes the lone caller (sec 2089): unquoted it read
       as ada with bea rung beside. Run as the Makefile runs it,
       FZN_TUNE_OTHERS_LATE_MS holds who else is rung from C, the last rung,
       for 3 s after its first ring: C's call-watch says `ring ID audio
       "ada also bea"` and then `ringing ID also +1` (sec 2089) -- the second,
       once learnt, was never said. Against a hub that names nobody else, the
       field is `-` or absent
    b  both answer; A holds it up
    c  A sends a frame; B and C each read it
    d  B sends a frame; A reads it, and C reads it too, A's host passing it on
       -- each frame read as from its sender, 0 the caller and B and C the
       numbers A gave them, and each host naming those numbers (sec 1024)
    d2 B sends video pieces 1, 2 and 4: A, the hub, measures B's leg -- three
       received and one lost -- and reports it to B, who reads it as what it
       sent; C counts none of them, they being B's leg and not C's; A asked for
       quality with no participant's number is refused (sec 1027)
    e  B hangs up; A still holds the call, and C's frame reaches A
    f  C hangs up; A holds the call no more
    g  a group's call (sec 1984): A makes the group cabin of B and C and rings
       it (`add call @cabin audio`); B and C list it ringing in as cabin's, its
       id the fifth field, and so does A; B answers, C declines, B hangs up; A,
       B and C each keep it in cabin's history -- answered at A and B, declined
       at C -- and B none of it under A. Against a daemon whose rings name no
       group, B lists the call as A's alone and keeps it under A. Each keeps who
       rang (sec 2054): `list call history @cabin`'s seventh field A's user at A,
       B and C, and `fuzznet call-history --peer @cabin` on B says "ada called
       everyone in cabin"; against a record naming no caller, "A call in cabin"
    w  `fuzznet call-watch` on B and C says the group's ring as `ring ID audio
       ada in cabin` (`"ada also bea" in cabin` at C), then A rings cabin again and hangs up unanswered, and each
       says `missed ID hung-up ada in cabin` (sec 2012): a phone's service
       shows the rest of the line as who calls. Against a watch that names no
       group, `ring ID audio ada`
    h  somebody out of a call that goes on (sec 2350): A rings cabin, B answers and
       C declines; A says C turned it down (`get call ID people`, state 5), B
       that C is not in it (4) and no more; C's `list call standing` has the
       call as cabin's, two in it. C joins it by `set call ID answer`: up at C,
       in it at A and B, and C's frame reaches B
    i  C hangs up, is offered it again, comes back, and its history says the call
       once, answered
    j  A, whose host carries it, leaves (`set call ID leave`): A lists it no more
       and is refused a frame, B's frame reaches C still, and A's own list of
       calls under way has it as carried here; A comes back. Against a hub that
       knows no leaving, the word is malformed
    k  C hangs up and A rings C into it again (`set call ID ring KEY`): C rings
       and answers; asked again, A is told that C is in the call
    l  A leaves it, as in j, and hangs up after: over at B and C, offered to neither. And
       leaving twice says ok twice
    m  a call of two made one of three: A rings B alone, B answers, and A rings C
       into it; C answers, and C's frame reaches B

Against a daemon whose hub passes no participant's frame on to the others, d fails at C
(run by hand, sec 1022).

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses: one
deadline, each daemon in its own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 700.0

WAIT = 20.0
GROUP_S = 120.0
HOSTS_S = 200.0
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")


def until(what, test, wait=WAIT):
	began = time.monotonic()
	while True:
		got = test()
		if got:
			return got
		if time.monotonic() - began > wait:
			raise failed("%s within %.0f s" % (what, wait))
		time.sleep(0.2)


def calls(sock):
	got = ask(sock, "list call").split()
	return {r.split(",")[0]: r.split(",")[1] for r in got[2:]} if got[:1] == ["ok"] else {}


def rows(sock):
	"""`list call` as {id: fields}."""
	got = ask(sock, "list call").split()
	return {r.split(",")[0]: r.split(",")[1:] for r in got[2:]} if got[:1] == ["ok"] else {}


def history(sock, whose):
	"""`list call history WHOSE` as {id: (direction, outcome)}."""
	got = ask(sock, "list call history " + whose).split()
	if got[:1] != ["ok"]:
		return {}
	return {r.split(",")[0]: (r.split(",")[1], r.split(",")[3]) for r in got[2:]}


def callers(sock, whose):
	"""`list call history WHOSE` as {id: caller}, the seventh field (sec 2054)."""
	got = ask(sock, "list call history " + whose).split()
	if got[:1] != ["ok"]:
		return {}
	return {r.split(",")[0]: (r.split(",") + [""] * 7)[6] for r in got[2:]}


def cli_said(cli, sock, *args):
	"""What `fuzznet ARGS` on SOCK printed, its status checked."""
	got = subprocess.run([cli] + list(args) + ["--node-socket", sock], stdout=subprocess.PIPE,
	                     stderr=subprocess.STDOUT, text=True, timeout=30)
	if got.returncode != 0:
		raise failed("fuzznet %s exited %d: %r" % (" ".join(args), got.returncode, got.stdout))
	return got.stdout


def people(sock, call, keys):
	"""`get call CALL people` as {who: state}, WHO by `keys`."""
	got = ask(sock, "get call %s people" % call).split()
	names = {k: who for who, k in keys.items()}
	return {names.get(r.split(",")[4]): int(r.split(",")[1]) for r in got[2:]} if got[:1] == ["ok"] else {}


def standing(sock):
	"""`list call standing` as {id: [kinds, user, group, seconds, in, here]}."""
	got = ask(sock, "list call standing").split()
	return {r.split(",")[0]: r.split(",")[1:] for r in got[2:]} if got[:1] == ["ok"] else {}


def frames(sock, call):
	got = ask(sock, "list frame %s" % call).split()
	return got[3:] if got[:1] == ["ok"] else []


class watcher:
	"""`fuzznet call-watch` on SOCK, its lines read as they come."""

	def __init__(self, cli, sock):
		self.lines = []
		self.lock = threading.Lock()
		self.proc = subprocess.Popen([cli, "call-watch", "--node-socket", sock],
		                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
		                             preexec_fn=live_trim.goes_with_us)
		threading.Thread(target=self.read, daemon=True).start()

	def read(self):
		for line in self.proc.stdout:
			with self.lock:
				self.lines.append(line.rstrip("\n"))

	def said(self):
		with self.lock:
			return list(self.lines)

	def stop(self):
		if self.proc.poll() is None:
			self.proc.kill()
		self.proc.wait(timeout=10)


def main(argv):
	if len(argv) != 3:
		print("usage: live_group_call.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2
	cli = os.path.abspath(argv[2])
	watches = {}

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(49200, 4, 200, 3)
	port = {"a": str(base), "b": str(base + 1), "c": str(base + 2)}
	names = {"b": "bea", "c": "cy"}
	# A AS EACH KNOWS IT, escaped as the verb takes a name, and as call-watch
	# writes it (sec 2089): at C a name that reads as two unquoted.
	a_named = {"b": "ada", "c": "ada%20also%20bea"}
	a_said = {"b": "ada", "c": '"ada also bea"'}
	started = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"],
				                    None)[PREKEY_HOST]
			for who in port:
				started[who] = daemon(run, who, dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]])
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")
			for who in ("b", "c"):
				card = ask(socks[who], "get card " + names[who])
				if not card.startswith("ok FZC1:"):
					raise failed("%s: get card answered %r" % (who, card))
				got = ask(socks["a"], "add contact %s %s" % (names[who], card.split(" ", 1)[1].strip()))
				if got.strip() != "ok " + keys[who]:
					raise failed("a: add contact %s answered %r" % (names[who], got))
				until("%s never kept A's request" % who.upper(),
				      lambda: ask(socks[who], "grant request %s %s" % (keys["a"], a_named[who])) == "ok", 30.0)
			two = re.compile(HOSTS_RE.pattern.replace("([1-9]\\d*)", "([2-9]|[1-9]\\d+)"))
			started["a"].wait_for(two, "A holding both hosts", within=HOSTS_S)
			for who in ("b", "c"):
				started[who].wait_for(HOSTS_RE, "%s holding A's host" % who.upper(), within=HOSTS_S)

			# a: A RINGS B AND C, each one's call-watch started first.
			for who in ("b", "c"):
				watches["a" + who] = watcher(cli, socks[who])
			rung = ask(socks["a"], "add call bea,cy audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("a: add call answered %r" % rung)
			call = rung[1]
			for who in ("b", "c"):
				until("a: %s never held the call ringing in" % who.upper(),
				      lambda: calls(socks[who]).get(call) == "ringing-in")
			# a: EACH TOLD WHO ELSE IS RUNG, sec 2054: the seventh field.
			for who, other in (("b", "c"), ("c", "b")):
				until("a: %s never listed %s as rung beside it, listing %r"
				      % (who.upper(), other.upper(), rows(socks[who]).get(call)),
				      lambda: rows(socks[who]).get(call, [])[5:6] == [keys[other]])
			if rows(socks["a"]).get(call, [])[5:6] != [keys["c"]]:
				raise failed("a: A lists its call of two as %r, not C rung beside B"
				             % rows(socks["a"]).get(call))
			said = cli_said(cli, socks["b"], "call-list")
			if "with ada  also rung: someone else" not in said:
				raise failed("a: call-list on B said %r, not C rung beside it" % said)
			# a: AND THE RING LINE SAYS IT, sec 2073: the other no contact here
			# -- or, learnt after the ring was said, a `ringing` line after
			# it (sec 2089). C learns it late where the hub holds it.
			late = int(os.environ.get("FZN_TUNE_OTHERS_LATE_MS", "0") or "0") > 0
			ringing = "ringing %s also +1" % call
			for who in ("b", "c"):
				ring = "ring %s audio %s" % (call, a_said[who])
				w = watches.pop("a" + who)
				until("a: %s's call-watch never said who else is rung, saying %r"
				      % (who.upper(), w.said()),
				      lambda: ring + " also +1" in w.said()
				      or (ring in w.said() and ringing in w.said()
				          and w.said().index(ring) < w.said().index(ringing)))
				if who == "c" and late and w.said()[:2] != [ring, ringing]:
					raise failed("a: C's call-watch, told who else is rung after its ring, "
					             "said %r, not the ring and then `ringing ID also +1`" % w.said())
				w.stop()
			print("livecheck: a: A rang B and C at once, both hold it ringing in, and each "
			      "is told who else is rung")

			# b: BOTH ANSWER.
			for who in ("b", "c"):
				expect(socks[who], who, "set call %s answer" % call, "ok")
			until("b: A never held the call up", lambda: calls(socks["a"]).get(call) == "up")
			print("livecheck: b: B and C answered, and A holds the call up")

			# WHO SENT IT, sec 1024: the caller 0, B 1 and C 2, in the order A rang.
			number = {"a": 0, "b": 1, "c": 2}

			def sends(frm, seq, to):
				said = ask(socks[frm], "add frame %s 1 %d 500 0 1 %02x" % (call, seq, seq))
				if said not in ("ok sent", "ok lost"):
					raise failed("%s: add frame answered %r" % (frm, said))
				want = "1,%d,500,0,1,%02x,%d" % (seq, seq, number[frm])
				for t in to:
					until("%s never read %s's frame %d" % (t.upper(), frm.upper(), seq),
					      lambda: want in frames(socks[t], call))

			# c: A'S FRAME TO BOTH; d: B'S TO A AND, THROUGH A, TO C.
			sends("a", 1, ("b", "c"))
			print("livecheck: c: A sent a frame, and B and C each read it")
			sends("b", 2, ("a", "c"))
			print("livecheck: d: B sent a frame, and A read it, and C, A's host passing it on")
			# WHO EACH NUMBER IS: A its participants, B and C each the other.
			def participants(who):
				got = ask(socks[who], "get call %s participants" % call).split()
				return set(got[2:]) if got[:1] == ["ok"] else None
			if participants("a") != {"1," + keys["b"], "2," + keys["c"]}:
				raise failed("d: A names its participants %r" % participants("a"))
			for who, other in (("b", "c"), ("c", "b")):
				until("d: %s never learned who %s is" % (who.upper(), other.upper()),
				      lambda: participants(who) == {"%d,%s" % (number[other], keys[other])})
			print("livecheck: d: each frame read as from its sender, and each host names them")

			# d2: EACH MEMBER'S LEG ITS OWN, sec 1027.
			for seq in (1, 2, 4):
				said = ask(socks["b"], "add frame %s 2 %d %d 0 1 ab" % (call, seq, 1000 + 40 * seq))
				if said not in ("ok sent", "ok lost"):
					raise failed("d2: add frame answered %r" % said)
			def quality(who, *index):
				return ask(socks[who], " ".join(("get call", call, "quality") + index)).split()
			until("d2: A never measured B's leg, 3 received and 1 lost",
			      lambda: any(r.startswith("2,received,3,1,") for r in quality("a", "1")[1:]))
			until("d2: B never read A's report of its leg",
			      lambda: any(r.startswith("2,sent,3,1,") for r in quality("b")[1:]))
			if any(r.startswith("2,received,") for r in quality("c")[1:]):
				raise failed("d2: C counted B's frames as its own leg: %r" % quality("c"))
			if not quality("a")[0].startswith("malformed"):
				raise failed("d2: A answered quality with no participant's number: %r" % quality("a"))
			print("livecheck: d2: A measured B's leg, 3 received and 1 lost, and B reads it; "
			      "C counted none")

			# e: B HANGS UP; THE CALL GOES ON.
			expect(socks["b"], "b", "set call %s hangup" % call, "ok")
			until("e: B still held the call", lambda: call not in calls(socks["b"]))
			if calls(socks["a"]).get(call) != "up":
				raise failed("e: A did not keep the call up with C still in it")
			sends("c", 3, ("a",))
			print("livecheck: e: B hung up, and A and C went on, C's frame reaching A")

			# f: C HANGS UP; THE CALL ENDS.
			expect(socks["c"], "c", "set call %s hangup" % call, "ok")
			until("f: A still held the call", lambda: call not in calls(socks["a"]))
			print("livecheck: f: C hung up too, and A holds the call no more")

			# a2: THE SAME TWO RUNG FROM THE COMMAND LINE, in binary: the list
			# was once escaped as one name ("bea%2ccy is no contact") since
			# names may hold spaces (fuzzypickles 20261225T0027Z).
			r = subprocess.run([cli, "call", "--to", "bea,cy", "--node-socket", socks["a"]],
			                   capture_output=True, text=True, timeout=30)
			if r.returncode != 0 or not r.stdout.startswith("id: "):
				raise failed("a2: call --to bea,cy answered %d %r %r" % (r.returncode, r.stdout, r.stderr))
			again = r.stdout.split()[1]
			for who in ("b", "c"):
				until("a2: %s never held the call rung from the command line" % who.upper(),
				      lambda: calls(socks[who]).get(again) == "ringing-in")
			expect(socks["a"], "a", "set call %s hangup" % again, "ok")
			print("livecheck: a2: the command line rang B and C at once, in binary")

			# g: A GROUP'S CALL, sec 1984.
			made = ask(socks["a"], "add group cabin").split()
			if len(made) != 2 or made[0] != "ok":
				raise failed("g: add group answered %r" % made)
			group = made[1]
			for who in ("b", "c"):
				expect(socks["a"], "a", "add member cabin %s" % names[who], "ok")
			for who in ("b", "c"):
				until("g: %s never held the group" % who.upper(),
				      lambda: "cabin," in ask(socks[who], "list group"), GROUP_S)
			got = ask(socks["a"], "add call @nosuch audio")
			if got.strip() != "error no such group":
				raise failed("g: a call of no group answered %r" % got)
			# w: EACH MEMBER'S WATCH, started before the group's ring.
			for who in ("b", "c"):
				watches[who] = watcher(cli, socks[who])
			rung = ask(socks["a"], "add call @cabin audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("g: add call @cabin answered %r" % rung)
			call = rung[1]
			for who in ("b", "c"):
				until("g: %s never held the call ringing in" % who.upper(),
				      lambda: rows(socks[who]).get(call, [""])[0] == "ringing-in")
				row = rows(socks[who])[call]
				if row[2:4] != [keys["a"], group]:
					raise failed("g: %s lists the group's call as %r, not A's in cabin %s"
					             % (who.upper(), row, group))
			if rows(socks["a"]).get(call, [])[3:4] != [group]:
				raise failed("g: A lists its group's call as %r" % rows(socks["a"]).get(call))
			# w: THE WATCH SAYS THE GROUP, sec 2012, read while it still rings: a
			# watch started at load asked first after C had turned it away.
			for who in ("b", "c"):
				w = watches[who]
				until("w: %s's call-watch never said the group's ring, saying %r"
				      % (who.upper(), w.said()),
				      lambda: "ring %s audio %s in cabin" % (call, a_said[who]) in w.said())
			expect(socks["b"], "b", "set call %s answer" % call, "ok")
			until("g: A never held the call up", lambda: rows(socks["a"]).get(call, [""])[0] == "up")
			expect(socks["c"], "c", "set call %s decline" % call, "ok")
			expect(socks["b"], "b", "set call %s hangup" % call, "ok")
			until("g: A still held the call", lambda: call not in rows(socks["a"]))
			for who, kept in (("a", ("out", "answered")), ("b", ("in", "answered")),
			                  ("c", ("in", "declined"))):
				until("g: %s never kept the call in cabin's history as %r" % (who.upper(), kept),
				      lambda: history(socks[who], "@cabin").get(call) == kept)
			if call in history(socks["b"], "ada"):
				raise failed("g: B kept the group's call under A too")
			# g: WHO RANG, KEPT, sec 2054.
			for who in ("a", "b", "c"):
				if callers(socks[who], "@cabin").get(call) != keys["a"]:
					raise failed("g: %s keeps cabin's call as rung by %r, not A"
					             % (who.upper(), callers(socks[who], "@cabin").get(call)))
			said = cli_said(cli, socks["b"], "call-history", "--peer", "@cabin")
			if "ada called everyone in cabin" not in said:
				raise failed("g: call-history on B said %r, not who rang" % said)
			print("livecheck: g: A rang cabin; B and C listed it as cabin's, and each keeps it "
			      "in cabin's history, not under A")

			# w: AND A RING MISSED, said as the group's.
			again = ask(socks["a"], "add call @cabin audio").split()
			if len(again) != 2 or again[0] != "ok":
				raise failed("w: add call @cabin answered %r" % again)
			for who in ("b", "c"):
				until("w: %s never held the second call ringing in" % who.upper(),
				      lambda: rows(socks[who]).get(again[1], [""])[0] == "ringing-in")
				until("w: %s's call-watch never said the second ring, saying %r"
				      % (who.upper(), watches[who].said()),
				      lambda: "ring %s audio %s in cabin" % (again[1], a_said[who]) in watches[who].said())
			expect(socks["a"], "a", "set call %s hangup" % again[1], "ok")
			for who in ("b", "c"):
				w = watches[who]
				until("w: %s's call-watch never said the group's missed call, saying %r"
				      % (who.upper(), w.said()),
				      lambda: "missed %s hung-up %s in cabin" % (again[1], a_said[who]) in w.said())
			print("livecheck: w: call-watch said the group's ring and its missed call as "
			      "`ada in cabin` on B and C")

			# h: A CALL THAT GOES ON WITHOUT ONE OF THEM, sec 2350.
			ringing, in_it, out, declined = 1, 2, 4, 5
			rung = ask(socks["a"], "add call @cabin audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("h: add call @cabin answered %r" % rung)
			call = rung[1]
			for who in ("b", "c"):
				until("h: %s never held the call ringing in" % who.upper(),
				      lambda: rows(socks[who]).get(call, [""])[0] == "ringing-in")
			expect(socks["b"], "b", "set call %s answer" % call, "ok")
			until("h: A never held the call up", lambda: rows(socks["a"]).get(call, [""])[0] == "up")
			expect(socks["c"], "c", "set call %s decline" % call, "ok")

			def sees(phase, who, want):
				until("%s: %s never said of who is in the call %r, saying %r"
				      % (phase, who.upper(), want, people(socks[who], call, keys)),
				      lambda: {k: v for k, v in people(socks[who], call, keys).items() if k in want} == want)

			sees("h", "a", {"a": in_it, "b": in_it, "c": declined})
			sees("h", "b", {"a": in_it, "b": in_it, "c": out})
			until("h: C was never offered the call that goes on, listing %r" % standing(socks["c"]),
			      lambda: standing(socks["c"]).get(call, [])[1:3] == [keys["a"], group]
			      and standing(socks["c"])[call][4:] == ["2", "0"])
			if standing(socks["b"]) or call in rows(socks["c"]):
				raise failed("h: B is offered a call it is in, %r, or C holds one it declined"
				             % standing(socks["b"]))

			def joins(phase, who):
				expect(socks[who], who, "set call %s answer" % call, "ok")
				if rows(socks[who]).get(call, [""])[0] != "up":
					raise failed("%s: %s joined, and does not hold the call up" % (phase, who.upper()))
				for w in ("a", "b", "c"):
					sees(phase, w, {who: in_it})

			def reaches(phase, frm, seq, to):
				# A JOIN'S SESSIONS STAND, and one datagram lost is no failure: a
				# frame more until one is read.
				sent = []

				def one():
					sent.append(seq + len(sent))
					ask(socks[frm], "add frame %s 1 %d 500 0 1 %02x" % (call, sent[-1], sent[-1]))
					time.sleep(0.2)
					return any(f.split(",")[:1] == ["1"] and int(f.split(",")[1]) in sent for f in frames(socks[to], call))
				until("%s: %s never read a frame of %s's" % (phase, to.upper(), frm.upper()), one)

			joins("h", "c")
			if call in standing(socks["c"]):
				raise failed("h: C is offered the call it is in")
			reaches("h", "c", 32, "b")
			print("livecheck: h: C, who declined, was told that the call goes on and joined it, and B hears C")

			# i: OUT AND BACK AGAIN.
			expect(socks["c"], "c", "set call %s hangup" % call, "ok")
			sees("i", "a", {"c": 3})
			until("i: C was not offered the call it left", lambda: call in standing(socks["c"]))
			joins("i", "c")
			print("livecheck: i: C left the call and came back into it")

			# j: THE ONE WHOSE HOST CARRIES IT LEAVES, and comes back.
			expect(socks["a"], "a", "set call %s leave" % call, "ok")
			if call in rows(socks["a"]) or standing(socks["a"]).get(call, [""])[-1] != "1":
				raise failed("j: A left, and lists %r, under way %r" % (rows(socks["a"]), standing(socks["a"])))
			said = ask(socks["a"], "add frame %s 1 99 500 0 1 63" % call)
			if said != "error the call ended: left":
				raise failed("j: A, who left, sent a frame: %r" % said)
			sees("j", "b", {"a": 3, "b": in_it, "c": in_it})
			reaches("j", "b", 64, "c")
			time.sleep(3.0)
			for who in ("b", "c"):
				if rows(socks[who]).get(call, [""])[0] != "up":
					raise failed("j: %s is out of the call A left: %r" % (who.upper(), rows(socks[who])))
			joins("j", "a")
			print("livecheck: j: A left the call its host carries, B and C went on in it, and A came back")

			# k: RUNG INTO IT ONCE MORE.
			expect(socks["c"], "c", "set call %s hangup" % call, "ok")
			sees("k", "a", {"c": 3})
			time.sleep(3.0)
			expect(socks["a"], "a", "set call %s ring %s" % (call, keys["c"]), "ok")
			until("k: C never rang again", lambda: rows(socks["c"]).get(call, [""])[0] == "ringing-in")
			sees("k", "b", {"c": ringing})
			joins("k", "c")
			said = ask(socks["a"], "set call %s ring %s" % (call, keys["c"]))
			if said != "error they are in the call":
				raise failed("k: A rang C, who is in the call: %r" % said)
			print("livecheck: k: A rang C into the call again, and C answered")

			# l: OVER FOR EVERYBODY, by whoever's host carries it, out of it already or not.
			for _ in range(2):
				expect(socks["a"], "a", "set call %s leave" % call, "ok")
			if rows(socks["b"]).get(call, [""])[0] != "up":
				raise failed("l: A, leaving twice, ended it for B")
			expect(socks["a"], "a", "set call %s hangup" % call, "ok")
			for who in ("b", "c"):
				until("l: %s still held the call" % who.upper(), lambda: call not in rows(socks[who]))
			time.sleep(4.0)
			for who in ("a", "b", "c"):
				if standing(socks[who]):
					raise failed("l: %s is offered a call that is over: %r" % (who.upper(), standing(socks[who])))
				got = history(socks[who], "@cabin").get(call)
				if got != (("out" if who == "a" else "in"), "answered"):
					raise failed("l: %s keeps the call as %r" % (who.upper(), got))
			print("livecheck: l: A hung up, having left it, and the call is over at all three and offered to none")

			# m: A THIRD BROUGHT INTO A CALL OF TWO.
			rung = ask(socks["a"], "add call bea audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("m: add call bea answered %r" % rung)
			call = rung[1]
			until("m: B never held the call ringing in", lambda: rows(socks["b"]).get(call, [""])[0] == "ringing-in")
			expect(socks["b"], "b", "set call %s answer" % call, "ok")
			sees("m", "a", {"a": in_it, "b": in_it})
			expect(socks["a"], "a", "set call %s ring %s" % (call, keys["c"]), "ok")
			until("m: C never rang", lambda: rows(socks["c"]).get(call, [""])[0] == "ringing-in")
			joins("m", "c")
			reaches("m", "c", 96, "b")
			expect(socks["a"], "a", "set call %s hangup" % call, "ok")
			for who in ("b", "c"):
				until("m: %s still held the call" % who.upper(), lambda: call not in rows(socks[who]))
			print("livecheck: m: A brought C into the call with B, and B hears C")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for w in watches.values():
				w.stop()
			for who in ("a", "b", "c"):
				if who in started:
					started[who].stop()
	print("livecheck: a call of three was carried through its hub")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
