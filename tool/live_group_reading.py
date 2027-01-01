#!/usr/bin/env python3
"""A reading told, and one taken out told so: `make livecheck`, sec 2046
(fuzzypickles' group of thirty, items 8 and 9).

Three stores over loopback. A (cy) is a contact of B (anna), and B of D
(dan); A and D do not know each other.

    a  A makes crew, adds B and makes B an admin; B adds D, and D's host
       names itself at A
    b  A writes a line and B reads it, read marks on at both: A hears `event
       message ID` naming the group once B's mark arrives, and `group-lines`
       says "(read by 1)" by the group's name and by its id alike, and
       `message-who` says B, by when, that nothing is known of D, and B's
       reaction (sec 2157); a line to B alone the same. On a
       daemon that tells no event for a mark, a view going by events says
       nothing until it is opened again
    n  A names B by an `@`, and B names D, whom A does not know (sec 2156): each
       reader's `group-lines` says who by its own name -- "@you" for itself,
       B's word and D's key at A -- and B, with crew muted, is told by
       `message-named` until it chooses not to be, and until it reads the line
    p  A asks a poll (sec 2272), B and D answer it and D changes its mind: the
       count is the same at all three, each voter by the reader's own name,
       and no vote is an unread line; a vote it does not ask for and an end by
       another than A are refused, and once A has ended it a vote is
       too
    q  B pins a line of A's (sec 2277): each of the three has it at the top by
       the id it knows the line by, and has none once D unpins it
    c  A takes D out; D, told, says in `group-show` that it was taken out,
       and says the group's id, asked by name, where it printed zeros

BOUNDED FROM INSIDE as live_group_roster.py is: one deadline, each daemon in
its own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import KEPT_RE, PREKEY_HOST, members  # noqa: E402
from live_group_roster import subscriber  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0

ROUNDS = 6
# HOW LONG A CHANGE, A LINE OR A MARK MAY TAKE while every host runs: a news
# round is 3 s after the act at the host that made it, and the asked host
# asks back as soon (sec 1004); a timed round is a minute, and a read mark
# rides the next round its reader makes.
TOLD_WITHIN = 90.0


def cli(prog, sock, args, code=0):
	"""The command line asked ARGS at SOCK; its stdout, where it ended with CODE."""
	r = subprocess.run([prog] + args + ["--node-socket", sock], capture_output=True, timeout=30)
	if r.returncode != code:
		raise failed("%r answered %d, not %d:\n%s%s" % (args, r.returncode, code,
		                                                r.stdout.decode(errors="replace"),
		                                                r.stderr.decode(errors="replace")))
	return r.stdout.decode(errors="replace")


def until(what, within, look):
	"""LOOK() asked each second until it is true; its last answer, or failed."""
	ends = time.monotonic() + within
	while True:
		got = look()
		if got:
			return got
		if time.monotonic() > ends:
			raise failed(what)
		time.sleep(1.0)


def line_of(prog, sock, text, group):
	"""The line of GROUP whose text is TEXT, as `group-lines` prints it, or ""."""
	for ln in cli(prog, sock, ["group-lines", "--group", group]).splitlines():
		if ln.endswith(": " + text) or (": " + text + " (") in ln:
			return ln
	return ""


def phase_b(prog, socks, gid, subs):
	"""A writes; B, holding the line, marks it read; A is told."""
	heard = subscriber(socks["a"], "A")
	subs.append(heard)
	cli(prog, socks["a"], ["group-send", "--group", "crew", "--text", "read me"])
	at_b = until("b: A's line never reached B", TOLD_WITHIN, lambda: line_of(prog, socks["b"], "read me", gid))
	line_id = at_b.split()[0]
	if not re.fullmatch(r"[0-9a-f]{32}", line_id):
		raise failed("b: B's group-lines gave no id: %r" % at_b)
	before = len(heard.lines())
	expect(socks["b"], "b", "set message @%s read %s" % (gid, line_id), "ok")
	# TOLD: nobody writes meanwhile, so the group's message event is the mark's.
	try:
		until("", TOLD_WITHIN, lambda: "event message " + gid in heard.lines()[before:])
	except failed:
		raise failed("b: B's reading was told at A as nothing: %r; A's line says %r"
		             % (heard.lines()[before:], line_of(prog, socks["a"], "read me", gid)))
	by_id = until("b: A never said B read its line, by the group's id: %r"
	              % line_of(prog, socks["a"], "read me", gid), TOLD_WITHIN,
	              lambda: "(read by 1)" in line_of(prog, socks["a"], "read me", gid)
	              and line_of(prog, socks["a"], "read me", gid))
	by_name = line_of(prog, socks["a"], "read me", "crew")
	if "(read by 1)" not in by_name:
		raise failed("b: by the group's id A says %r, and by its name %r" % (by_id, by_name))
	# WHO, BY NAME, sec 2157: B by when, D of whom nothing is known, and B's reaction.
	cli(prog, socks["b"], ["message-react", "--to-group", gid, "--id", line_id, "--value", "+1"])
	who = ["message-who", "--to-group", "crew", "--id"]
	sent_id = by_name.split()[0]
	said = until("b: A was not told who reacted: %r" % cli(prog, socks["a"], who + [sent_id]), TOLD_WITHIN,
	             lambda: "anna: +1 " in cli(prog, socks["a"], who + [sent_id]) and cli(prog, socks["a"], who + [sent_id]))
	if not re.fullmatch(r"read: anna by \S+Z\nnot known: 1, who do not tell when they have read\nanna: \+1 \S+Z\n", said):
		raise failed("b: A says who has read its line as %r" % said)
	by_verb = ask(socks["a"], "list message readers @crew").strip()
	if not re.fullmatch(r"ok 1 0 [0-9a-f]{16},[0-9]+,[0-9]+,anna", by_verb):
		raise failed("b: the verb says who has read crew as %r" % by_verb)
	# A CONTACT ALONE: before they tell, and after.
	cli(prog, socks["a"], ["message-send", "--to", "anna", "--text", "just you"])
	def one(sock, name):
		for ln in cli(prog, sock, ["inbox", "--ids", "--peer", name]).splitlines():
			if "just you" in ln:
				return re.search(r"[0-9a-f]{32}", ln).group(0)
		return ""
	mine = until("b: A does not list its own line to B", 5.0, lambda: one(socks["a"], "anna"))
	theirs = until("b: A's line to B alone never came", TOLD_WITHIN, lambda: one(socks["b"], "cy"))
	said = cli(prog, socks["a"], ["message-who", "--to", "anna", "--id", mine])
	if said != "not known: 1, who do not tell when they have read\n":
		raise failed("b: of a line B has said nothing of, A says %r" % said)
	expect(socks["b"], "b", "set message cy read %s" % theirs, "ok")
	until("b: A was not told by when B read it: %r" % cli(prog, socks["a"], ["message-who", "--to", "anna", "--id", mine]),
	      TOLD_WITHIN, lambda: re.fullmatch(r"read: anna by \S+Z\n", cli(prog, socks["a"], ["message-who", "--to", "anna", "--id", mine])))
	# DELETED HERE, there is no line to ask about.
	expect(socks["a"], "a", "remove message anna here out %s" % mine, "ok")
	r = subprocess.run([prog, "message-who", "--to", "anna", "--id", mine, "--node-socket", socks["a"]],
	                   capture_output=True, timeout=30)
	if r.returncode == 0 or b"no line of that conversation has that id" not in r.stdout + r.stderr:
		raise failed("b: of a line A deleted, A says %r %r" % (r.stdout, r.stderr))
	print("livecheck: b: B's reading told at A, read by 1 by name and by id, and who and by when; one to one too")


def phase_n(prog, socks, gid, roots):
	"""A names B, and B names D whom A does not know: each reader's own words."""
	cli(prog, socks["a"], ["group-send", "--group", "crew", "--text", "@anna look, @nobody"])
	at_b = until("n: B was not named by A, as B is asked", TOLD_WITHIN,
	             lambda: line_of(prog, socks["b"], "@you look, @nobody", gid))
	line_id = at_b.split()[0]
	if not line_of(prog, socks["a"], "@anna look, @nobody", "crew"):
		raise failed("n: A's own line is not said by A's name for B: %r" % cli(prog, socks["a"], ["group-lines", "--group", "crew"]))
	# TOLD THOUGH MUTED, unless this user says otherwise for the group.
	expect(socks["b"], "b", "set setting host message/mute/%s on" % gid[:48], "ok")
	said = cli(prog, socks["b"], ["message-named"])
	if not said.startswith(line_id + " @") or "not told" in said or len(said.splitlines()) != 1:
		raise failed("n: B, crew muted, is told it was named as %r" % said)
	# BY THE VERB, as a client of before binary reads it.
	said = ask(socks["b"], "list message named").strip()
	if not re.fullmatch("ok 1 0 %s,%s,[0-9]+,1" % (gid, line_id), said):
		raise failed("n: the verb says B was named as %r" % said)
	expect(socks["b"], "b", "set setting host message/named/%s off" % gid[:48], "ok")
	said = cli(prog, socks["b"], ["message-named"])
	if "(not told while it is muted)" not in said:
		raise failed("n: B chose not to be told in crew, and message-named says %r" % said)
	expect(socks["b"], "b", "remove setting host message/named/%s" % gid[:48], "ok")
	expect(socks["b"], "b", "remove setting host message/mute/%s" % gid[:48], "ok")
	expect(socks["b"], "b", "set message @%s read %s" % (gid, line_id), "ok")
	said = cli(prog, socks["b"], ["message-named"])
	if "no unread line names you" not in said:
		raise failed("n: B read the line, and message-named says %r" % said)
	# DELETED FOR B ALONE, sec 2158: it names them no more, and stands at A.
	cli(prog, socks["a"], ["group-send", "--group", "crew", "--text", "@anna again"])
	line_id = until("n: B was not named again", TOLD_WITHIN, lambda: line_of(prog, socks["b"], "@you again", gid)).split()[0]
	if not cli(prog, socks["b"], ["message-named"]).startswith(line_id + " @"):
		raise failed("n: fixture: B is not told of the second line")
	expect(socks["b"], "b", "remove message @%s here in %s" % (gid, line_id), "ok")
	said = cli(prog, socks["b"], ["message-named"])
	if "no unread line names you" not in said:
		raise failed("n: B deleted the line, and message-named says %r" % said)
	if not line_of(prog, socks["a"], "@anna again", "crew"):
		raise failed("n: a line B deleted for themselves went at A")
	# WHO IS NAMED UNKNOWN TO A READER: B's word for them, and their key.
	cli(prog, socks["b"], ["group-send", "--group", gid, "--text", "@dan yes"])
	until("n: D was not named by B", TOLD_WITHIN, lambda: line_of(prog, socks["d"], "@you yes", gid))
	until("n: A, who has no contact D, was not told whom B named: %r"
	      % cli(prog, socks["a"], ["group-lines", "--group", "crew"]), TOLD_WITHIN,
	      lambda: line_of(prog, socks["a"], "@dan (%s) yes" % roots["d"][:8], "crew"))
	print("livecheck: n: named at B though muted, and said at each by its own name")


def phase_p(prog, socks, gid, roots):
	"""A poll by A: voted in at B and at D, counted alike everywhere, and ended."""
	def votes(who, line_id):
		return cli(prog, socks[who], ["message-votes", "--to-group", gid, "--id", line_id])

	def refused(who, args, why):
		r = subprocess.run([prog] + args + ["--node-socket", socks[who]], capture_output=True, timeout=30)
		if r.returncode == 0 or why not in (r.stdout + r.stderr).decode(errors="replace"):
			raise failed("p: %r at %s was not refused for %r: %r" % (args, who.upper(), why, r))

	cli(prog, socks["a"], ["message-poll", "--to-group", "crew", "--text", "Lunch?", "--option", "Pizza", "--option", "Sushi bar"])
	asked = "asks Lunch? 1. Pizza 2. Sushi bar"
	ids = {who: until("p: %s never held the poll" % who.upper(), TOLD_WITHIN,
	                  lambda: line_of(prog, socks[who], asked, gid)).split()[0] for who in ("a", "b", "d")}
	expect(socks["a"], "a", "set message @%s read %s" % (gid, ids["a"]), "ok")
	vote = lambda who, n: cli(prog, socks[who], ["message-vote", "--to-group", gid, "--id", ids[who]] + (["--choice", n] if n else []))
	vote("b", "1")
	vote("d", "1")
	vote("d", "2")
	said = "Lunch? (one answer each%s)\n1. Pizza: 1 (%s)\n2. Sushi bar: 1 (%s)\n"
	names = {"a": ("anna", roots["d"][:16]), "b": ("you", "dan"), "d": ("anna", "you")}
	for who in ("a", "b", "d"):
		until("p: %s does not count the votes: %r" % (who.upper(), votes(who, ids[who])), TOLD_WITHIN,
		      lambda: votes(who, ids[who]) == said % ("", *names[who]))
	rows = [w for w in ask(socks["a"], "list message unread").split() if w.startswith(gid[:48]) and w.split(",")[1] != "0"]
	if rows:
		raise failed("p: votes are unread lines at A: %r" % rows)
	refused("b", ["message-vote", "--to-group", gid, "--id", ids["b"], "--choice", "1,2"], "one of that poll's options")
	refused("b", ["message-vote", "--to-group", gid, "--id", ids["b"], "--choice", "3"], "one of that poll's options")
	refused("b", ["message-poll-end", "--to-group", gid, "--id", ids["b"], "--force"], "not yours")
	refused("a", ["message-poll-end", "--to-group", gid, "--id", ids["a"]], "--force ends it")
	cli(prog, socks["a"], ["message-poll-end", "--to-group", gid, "--id", ids["a"], "--force"])
	for who in ("b", "d"):
		until("p: %s was not told the poll ended: %r" % (who.upper(), votes(who, ids[who])), TOLD_WITHIN,
		      lambda: votes(who, ids[who]) == said % (", ended", *names[who]))
	refused("b", ["message-vote", "--to-group", gid, "--id", ids["b"], "--choice", "2"], "has ended")
	print("livecheck: p: a poll asked, answered by two and ended, counted alike at all three")


def phase_q(prog, socks, gid):
	"""A's line pinned by B, seen at every member, and then pinned no more by D."""
	pinned = lambda who: cli(prog, socks[who], ["message-pin-line", "--to-group", gid])
	cli(prog, socks["a"], ["group-send", "--group", "crew", "--text", "the gate code is 4417"])
	ids = {who: until("q: %s never held the line" % who.upper(), TOLD_WITHIN,
	                  lambda: line_of(prog, socks[who], "the gate code is 4417", gid)).split()[0] for who in ("a", "b", "d")}
	for who in ("a", "b", "d"):
		if pinned(who) != "no line is pinned\n":
			raise failed("q: with none pinned %s says %r" % (who.upper(), pinned(who)))
	cli(prog, socks["b"], ["message-pin-line", "--to-group", gid, "--id", ids["b"]])
	for who in ("a", "b", "d"):
		want = "%s %s: the gate code is 4417\n" % (ids[who], "yours" if who == "a" else "theirs")
		try:
			until("", TOLD_WITHIN, lambda: pinned(who) == want)
		except failed:
			raise failed("q: %s has pinned %r, not %r" % (who.upper(), pinned(who), want))
	cli(prog, socks["d"], ["message-pin-line", "--to-group", gid, "--value", "off"])
	for who in ("a", "b", "d"):
		until("q: %s still has pinned %r" % (who.upper(), pinned(who)), TOLD_WITHIN, lambda: pinned(who) == "no line is pinned\n")
	# ONE'S OWN, by the id its own listing gives it.
	cli(prog, socks["a"], ["message-pin-line", "--to-group", "crew", "--id", ids["a"]])
	for who in ("a", "d"):
		until("q: %s has not what A pinned of its own" % who.upper(), TOLD_WITHIN,
		      lambda: pinned(who).startswith(ids[who]))
	print("livecheck: q: a line of one's pinned by another, seen at all three by its own id, and unpinned by the third")


def phase_c(prog, socks, gid, d_root, subs):
	"""A takes D out; D's group-show says so, and says the group's id, not zeros."""
	# D'S NAME FOR crew, as its list gave it while D was in it.
	name_at_d = None
	for w in ask(socks["d"], "list group").split()[3:]:
		if w.split(",")[2] == gid:
			name_at_d = w.split(",")[0]
	if not name_at_d:
		raise failed("c: D does not list crew: %r" % ask(socks["d"], "list group"))
	out = subscriber(socks["d"], "D")
	subs.append(out)
	if ask(socks["a"], "remove member crew " + d_root).strip() != "ok":
		raise failed("c: A could not take D out")
	if out.wait("event removed " + gid, TOLD_WITHIN) is None:
		raise failed("c: D was taken out and heard %r" % out.lines()[-8:])
	r = subprocess.run([prog, "group-show", "--group", name_at_d, "--node-socket", socks["d"]],
	                   capture_output=True, timeout=30)
	said = r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
	if "0" * 64 in said:
		raise failed("c: D's group-show (of %s), taken out, printed an id of zeros: %r" % (name_at_d, said))
	# ITS ID STILL SAID, asked of the node by name, where no listing names it.
	if "chat_id (hex): " + gid not in said:
		raise failed("c: D's group-show (of %s), taken out, did not say its id %s: %r" % (name_at_d, gid, said))
	if "taken out" not in said:
		raise failed("c: D's group-show (of %s), taken out, did not say so: %r" % (name_at_d, said))
	print("livecheck: c: D taken out, and group-show says %r" % [l for l in said.splitlines() if "taken out" in l][0])


def main(argv):
	if len(argv) != 3:
		print("usage: live_group_reading.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	prog = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(54000, 3, 200, 3)
	port = {"a": str(base), "b": str(base + 1), "d": str(base + 2)}
	subs = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		def up(who, tag):
			started[who] = daemon(run, tag, dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]])
			return started[who]

		def turn(who, tag):
			if who in started:
				started.pop(who).stop()
			d = up(who, tag)
			d.wait_for(ROUND_DONE_RE, "%s's round" % who.upper())
			return d

		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"],
				                    None)[PREKEY_HOST]
			for who in port:
				up(who, who + "0")
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")
			for who in ("a", "b"):
				expect(socks[who], who, "set setting estate message/read-marks on", "ok")
			for asker, asked, name, back in (("a", "b", "anna", "cy"), ("b", "d", "dan", "anna")):
				card = ask(socks[asked], "get card " + name)
				if not card.startswith("ok FZC1:"):
					raise failed("get card at %s answered %r" % (asked.upper(), card))
				got = ask(socks[asker], "add contact %s %s" % (name, card.split(" ", 1)[1].strip()))
				if got.strip() != "ok " + keys[asked]:
					raise failed("%s's add contact %s answered %r" % (asker.upper(), name, got))
				started[asked].wait_for(KEPT_RE, "%s keeping %s's request"
				                        % (asked.upper(), asker.upper()), within=30.0)
				expect(socks[asked], asked, "grant request %s %s" % (keys[asker], back), "ok")
			me = ask(socks["d"], "get identity").split()
			if len(me) != 3 or me[0] != "ok":
				raise failed("D's get identity answered %r" % me)
			d_root = me[2]

			# a: crew, made at A, B its admin too, and D added by B.
			made = ask(socks["a"], "add group crew").split()
			if len(made) != 2 or made[0] != "ok" or len(made[1]) != 64:
				raise failed("a: add group crew answered %r" % made)
			gid = made[1]
			expect(socks["a"], "a", "add member crew anna", "ok")
			expect(socks["a"], "a", "add admin crew anna", "ok")
			for rnd in range(ROUNDS):
				for who in ("a", "b"):
					turn(who, "%s-a%d" % (who, rnd))
				rows = ask(socks["b"], "list group").split()[3:]
				if [w.split(",")[3] for w in rows if w.split(",")[2] == gid] == ["1"]:
					break
			else:
				raise failed("a: B never held crew as its admin: %r" % ask(socks["b"], "list group"))
			expect(socks["b"], "b", "add member %s dan" % gid, "ok")
			until("a: D never held crew: %r" % ask(socks["d"], "list group"), TOLD_WITHIN,
			      lambda: gid in ask(socks["d"], "list group"))
			until("a: D's host never named itself at A: %r" % ask(socks["a"], "get group crew water"),
			      TOLD_WITHIN, lambda: keys["d"][:16] in ask(socks["a"], "get group crew water"))
			print("livecheck: a: A made crew, B its admin added D, and D's host named itself at A")

			faults = []
			# b: A READING TOLD.
			try:
				phase_b(prog, socks, gid, subs)
			except failed as e:
				faults.append(str(e))
			# n: WHOM A LINE NAMES, sec 2156.
			try:
				phase_n(prog, socks, gid, {"d": d_root})
			except failed as e:
				faults.append(str(e))
			# p: A POLL, sec 2272.
			try:
				phase_p(prog, socks, gid, {"d": d_root})
				phase_q(prog, socks, gid)
			except failed as e:
				faults.append(str(e))
			# c: D TAKEN OUT, and told so by group-show.
			try:
				phase_c(prog, socks, gid, d_root, subs)
			except failed as e:
				faults.append(str(e))
			if faults:
				raise failed("\n  ".join(faults))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except (subprocess.TimeoutExpired, socket.timeout) as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for s in subs:
				s.close()
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						# STILL OUR CHILD, sec 741.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a reading in a group told, one taken out told so")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
