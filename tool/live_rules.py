#!/usr/bin/env python3
"""What somebody may do, said once for all one's machines: `make livecheck`, sec 1871.

    0  sec 1935: an estate founded says it starts from everything allowed, written as it was
       founded, and M1 runs M2's verbs by it; D, deployed with start.conf `rules-start deny`,
       founds its estate denying, its person managing everything first; a start.conf with a
       name it does not know stops a host, naming the line. Then each machine says, as below
    a  M1 and M2, two machines of one estate, neither with a door; funk, a contact, with a
       device of his own, F. A code of either is none yet
    b  one rule at M1, funk may look everywhere: both machines open to him, by his key, and
       at both he looks and changes nothing
    c  one more, he manages M2 alone: there he does everything, and at M1 no more than before
    d  that one ended, he looks at M2 again and no more, with his visit going on
    e  his login taken away at M1: the rule that was left goes with it, and he is in at neither
    f  N, a new machine that knows nobody, given his card: he manages it at once, before he has
       answered it, and a second time changes nothing (sec 1878)
    g  N2, another new one, joins N by a code funk asks of N from F: his too by the same rule,
       and no device of his own
    h  from either end, sec 1888: denying everything is refused while nobody would manage
       everything; as a person does it, they are given everything first, once. M1 then runs M2's verbs by that
       rule, with no remote/admin at M2; a rule of nothing for every machine takes it away. All
       allowed, M1 runs them with no rule for it, the person manages and a stranger's login
       does nothing, a person taken away by name may not, and funk, of another estate, gets
       nothing by it
    i  groups, sec 1892: denying again, the person kept by a group alone, which lets M1 run
       M2's verbs; M1 in a group of machines given nothing may not, out of it may again; and
       the member that alone keeps the person is not taken out
    j  an exception, sec 1935: all allowed, every machine banned, and M1 still let manage:
       M1 runs M2's verbs again; the exception ended, it may not; back to the host's start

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

live_trim.DEADLINE = time.monotonic() + 640.0
WHO = ("m1", "m2", "f", "n", "n2", "d")
LOOK, CHANGE = "list hostup", "set setting host x/seen 1"


def main(argv):
	if len(argv) != 3:
		print("usage: live_rules.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(29000, 6, 100, 6)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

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
					raise failed(what)
				time.sleep(0.25)

		def cli(who, *args):
			r = subprocess.run([fuzznet, *args, "--node-socket", socks[who]], capture_output=True, text=True, timeout=60)
			return r.returncode, r.stdout + r.stderr

		def rules(who, *args):
			rc, out = cli(who, *args)
			if rc:
				raise failed("%s at %s ended %d: %r" % (args[0], who, rc, out[:300]))
			return out

		def comes(to):
			"""Funk at the door of `to`, by his key; again where it is busy."""
			end = time.monotonic() + 60.0
			while True:
				code = said(to, "get visit-code").split()
				if len(code) < 2 or code[0] != "ok":
					return False
				rc, _ = cli("f", "visit", "--code", code[1])
				if rc != 3 or time.monotonic() > end:
					return rc == 0
				time.sleep(1.0)

		def at(to, line):
			return said("f", "rrpc line at %s %s" % (key[to], line)).startswith("ok ok")

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "rules-" + who
				os.mkdir(dirs[who])
				if who == "d":
					with open(os.path.join(dirs[who], "start.conf"), "w") as f:
						f.write("# as deployed\nrules-start deny\nidle-off 120\n")
				if who not in ("m2", "n2"):
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			for who in ("m1", "f", "n"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			code = does("m1", "add invite delegable").split()[1]
			root = said("m1", "get identity").split()[2]
			until("M2 never asked to join", lambda: said("m2", "add join " + code).startswith("ok"), 20.0)
			until("M2 never joined", lambda: said("m2", "get identity").split()[2] == root)
			until("M2 took no address", lambda: said("m2", "set setting host net/address 127.0.0.1 " + port["m2"]) == "ok")
			key = {k: said(k, "get identity").split()[1] for k in WHO}
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(does("m1", "get card home").split(" ", 1)[1])
			does("f", "add contact home " + path)
			until("funk's request never reached M1", lambda: key["f"] in said("m1", "list request"))
			does("m1", "grant request %s funk" % key["f"])
			until("M2 never knew funk", lambda: key["f"] in said("m2", "list contact"), 150.0)
			until("M1 never knew which machine M2 is", lambda: said("m1", "list machine").startswith("ok 2 "), 150.0)
			# 0: WHERE THE RULES START, sec 1935.
			until("0: the estate founded at M1 never said it allows everything", lambda: said("m1", "get rule default") == "ok allow")
			until("0: all allowed as founded, M1 may not run M2's verbs",
			      lambda: said("m1", "rrpc line at %s %s" % (key["m2"], CHANGE)).startswith("ok ok"))
			until("0: D, deployed denying, never said so", lambda: said("d", "get rule default") == "ok deny")
			person_d = "fuzznet:" + said("d", "get identity").split()[2]
			if person_d + " may manage everything on every machine" not in rules("d", "rule-list"):
				raise failed("0: D's person is not given everything first: %r" % rules("d", "rule-list"))
			bad = os.path.join(scratch, "bad")
			os.mkdir(bad)
			with open(os.path.join(bad, "start.conf"), "w") as f:
				f.write("rules-start deny\nrules-begin allow\n")
			r = subprocess.run([run.fuzznetd, "--fuzznet-dir=" + bad, "--prekey"], capture_output=True, text=True, timeout=30)
			if r.returncode != 2 or "start.conf, line 2" not in r.stderr:
				raise failed("0: a start.conf with an unknown name was taken: %d %r" % (r.returncode, r.stderr[-300:]))
			# AND THE MACHINE'S IDLE TIME AND WAY OFF AS DEPLOYED, sec 1943 and 1944: a value out of
			# range refused; a way off in a file others may write refused; D's idle time in force,
			# which with no way off is the alarm saying so.
			for text, mode, line in (("idle-off 59\n", 0o600, "line 1"), ("idle-off 60\nswitch-off true\n", 0o620, "line 2")):
				with open(os.path.join(bad, "start.conf"), "w") as f:
					f.write(text)
				os.chmod(os.path.join(bad, "start.conf"), mode)
				r = subprocess.run([run.fuzznetd, "--fuzznet-dir=" + bad, "--prekey"], capture_output=True, text=True, timeout=30)
				if r.returncode != 2 or "start.conf, " + line not in r.stderr:
					raise failed("0: start.conf %r (mode %o) was taken: %d %r" % (text, mode, r.returncode, r.stderr[-300:]))
			until("0: D never said its deployed idle time to the estate",
			      lambda: said("d", "get setting host host/idle-off-deployed").endswith(" 120"), 90.0)
			until("0: D's deployed idle time, with no way off, was no alarm",
			      lambda: "fzn.hostup.no-switch-off" in said("d", "list alarm 0") and "120%20s" in said("d", "list alarm 0"), 60.0)
			rules("m1", "rule-default", "--value", "none")
			until("0: M2 never heard each machine says", lambda: said("m2", "get rule default") == "ok none")
			until("0: each machine saying, M1 still runs M2's verbs",
			      lambda: not said("m1", "rrpc line at %s %s" % (key["m2"], CHANGE)).startswith("ok ok"))
			print("livecheck: 0: founded allowing everything, deployed denying, and each machine saying when asked")

			for m in ("m1", "m2"):
				if said(m, "get visit-code").startswith("ok"):
					raise failed("a: %s gives a code with nobody let in" % m)
			print("livecheck: a: two machines, and a door at neither")

			rules("m1", "rule-add", "--name", "fuzznet:" + key["f"], "--value", "look")
			for m in ("m1", "m2"):
				until("b: funk is not let in at %s: %r" % (m, said(m, "list rule")), lambda: comes(m), 60.0)
				if not at(m, LOOK) or at(m, CHANGE):
					raise failed("b: at %s funk looks %r and changes %r" % (m, at(m, LOOK), at(m, CHANGE)))
			print("livecheck: b: one rule, and he looks at both and changes nothing")

			made = rules("m1", "rule-add", "--name", "fuzznet:" + key["f"], "--value", "manage", "--host", key["m2"][:16])
			name = [w for w in made.split() if len(w) == 8 and all(c in "0123456789abcdef" for c in w)][0]
			until("c: funk may not manage M2", lambda: at("m2", CHANGE))
			if at("m1", CHANGE):
				raise failed("c: a rule for M2 lets him change M1")
			listed = rules("m2", "rule-list")
			if listed.count("\n") != 2 or "every machine" not in listed or name not in listed:
				raise failed("c: M2 lists %r" % listed)
			print("livecheck: c: a second for one machine, and he manages that one alone")

			rc, why = cli("m2", "rule-why", "--name", "fuzznet:" + key["f"])
			if rc or "may manage everything here, by the rule " + name not in why:
				raise failed("c: why he may manage M2 is said as %r" % why)
			rc, why = cli("m1", "rule-why", "--name", "fuzznet:" + key["f"], "--key", "hostup")
			if rc or "may look at hostup here, by the rule" not in why:
				raise failed("c: why he may look at M1 is said as %r" % why)
			rc, why = cli("m1", "rule-why", "--name", "login:nobody")
			if rc != 2 or "nothing says they may" not in why:
				raise failed("c: why nobody may is said as %r" % why)
			rules("m1", "rule-remove", "--id", name)
			until("d: the rule ended, funk manages M2 still", lambda: not at("m2", CHANGE))
			if not at("m2", LOOK):
				raise failed("d: with that rule went what the other gives")
			print("livecheck: d: that one ended, he looks as before, his visit going on")

			does("m1", "remove login config fuzznet:" + key["f"])
			for m in ("m1", "m2"):
				until("e: funk, with no login, may look at %s" % m, lambda: not at(m, LOOK))
			if "no rule" not in rules("m1", "rule-list"):
				raise failed("e: a rule is left for somebody with no login: %r" % rules("m1", "rule-list"))
			print("livecheck: e: his login gone, the rule is too and he is in at neither")

			card = does("f", "get card funk").split(" ", 1)[1].strip()
			out = rules("n", "rule-add", "--card", card, "--value", "manage")
			if "contact\tfunk\n" not in out or "password\t" in out:
				raise failed("f: the card made %r" % out)
			until("f: funk does not come in at the machine given his card", lambda: comes("n"), 30.0)
			if not at("n", CHANGE):
				raise failed("f: he is in, and manages nothing")
			until("f: funk was never asked to have it as a contact", lambda: key["n"] in said("f", "list request"))
			if "contact\tfunk\n" not in rules("n", "rule-add", "--card", card, "--value", "look") or not at("n", CHANGE):
				raise failed("f: his card a second time is somebody else, or takes from him")
			print("livecheck: f: a new machine given his card is his to manage at once")

			# N2, BESIDE N, by a code funk asks of N from his own device: his too by the one rule.
			got = said("f", "rrpc line at %s add invite delegable" % key["n"])
			if not got.startswith("ok ok%20FZI1:"):
				raise failed("g: N gives funk no code: %r" % got[:200])
			code = got.split("ok%20", 1)[1].split("%0a")[0]
			until("g: N2 never joined N", lambda: said("n2", "add join " + code).startswith("ok"), 20.0)
			until("g: N2 is not of N's estate", lambda: said("n2", "get identity").split()[2] == said("n", "get identity").split()[2])
			until("g: N2 took no address", lambda: said("n2", "set setting host net/address 127.0.0.1 " + port["n2"]) == "ok")
			key["n2"] = said("n2", "get identity").split()[1]
			until("g: funk does not come in at N2: %r" % said("n2", "list rule"), lambda: comes("n2"), 150.0)
			until("g: he is in at N2, and manages nothing", lambda: at("n2", CHANGE))
			if key["n2"] in said("f", "list sibling"):
				raise failed("g: N2 is a device of funk's own")
			print("livecheck: g: a second machine beside it, by a code he asked for from his own device, is his as well")

			def m1_at_m2():
				return said("m1", "rrpc line at %s %s" % (key["m2"], CHANGE)).startswith("ok ok")

			if m1_at_m2():
				raise failed("h: M1 runs M2's verbs before any rule or remote/admin")
			out = said("m1", "set rule default deny")
			if not out.startswith("denied") or "manage everything" not in out:
				raise failed("h: denying everything with nobody to manage was %r" % out[:200])
			out = rules("m1", "rule-default", "--value", "deny")
			if "nothing is allowed" not in out or "you manage everything" not in out:
				raise failed("h: denying everything as a person does it said %r" % out[:300])
			person = out.split("\t")[1]
			if "nothing is allowed" not in rules("m1", "rule-default", "--value", "deny") or person not in rules("m1", "rule-list") \
			   or rules("m1", "rule-list").count("\n") != 2:
				raise failed("h: denying a second time made the exception twice: %r" % rules("m1", "rule-list"))
			rc, out = cli("m1", "rule-remove", "--id", person)
			if rc == 0:
				raise failed("h: the one rule that keeps the person was ended while denying")
			until("h: M1 may not run M2's verbs by the person's rule", m1_at_m2)
			rc, why = cli("m2", "rule-why", "--name", "login:nobody")
			if rc != 2:
				raise failed("h: denying, nobody may: %r" % why)
			machines = rules("m1", "rule-add", "--name", "machine:all", "--value", "nothing")
			machines = [w for w in machines.split() if len(w) == 8 and all(c in "0123456789abcdef" for c in w)][0]
			until("h: a rule of nothing for every machine did not take M1's away", lambda: not m1_at_m2())
			rules("m1", "rule-remove", "--id", machines)
			rules("m1", "rule-default", "--value", "allow")
			rules("m1", "rule-remove", "--id", person)
			until("h: all allowed, M1 may not run M2's verbs", m1_at_m2)
			rc, why = cli("m2", "rule-why", "--name", "fuzznet:" + root)
			if "manage everything here, as the estate allows" not in why:
				raise failed("h: all allowed, why the person may is said as %r" % why)
			# EVERYTHING ALLOWED IS THE ESTATE'S OWN: a login made for somebody else gets nothing by it.
			rc, why = cli("m2", "rule-why", "--name", "login:nobody")
			if rc != 2:
				raise failed("h: all allowed, a stranger's login may: %r" % why)
			if at("m2", CHANGE):
				raise failed("h: all allowed, funk of another estate changes M2")
			rules("m1", "rule-add", "--name", "fuzznet:" + root, "--value", "nothing")
			until("h: the person taken away by name still runs M2's verbs", lambda: not m1_at_m2())
			if "everything is allowed" not in rules("m2", "rule-default"):
				raise failed("h: M2 does not say where its rules start")
			print("livecheck: h: from either end, the exception first, and machines by the rules")

			# i: GROUPS. The person kept by being in one, the default denying.
			listed = rules("m1", "rule-list")
			for line in listed.splitlines():
				if line[:8] and all(c in "0123456789abcdef" for c in line[:8]) and "\t" in line:
					rules("m1", "rule-remove", "--id", line[:8])
			rules("m1", "rule-default", "--value", "none")
			keeper = rules("m1", "rule-member", "--value", "admins", "--name", "fuzznet:" + root).split()[1]
			rules("m1", "rule-add", "--name", "group:admins", "--value", "manage")
			out = said("m1", "set rule default deny")
			if out != "ok deny":
				raise failed("i: denying with the person kept by a group was %r" % out)
			mid = said("m1", "list machine").split()
			m1_machine = [r.split(",")[0] for r in mid[2:] if key["m1"] in r][0]
			until("i: by the person's group, M1 may not run M2's verbs", m1_at_m2)
			# A GROUP OF MACHINES, and a rule of nothing for it: M1 in it is refused.
			taken = rules("m1", "rule-add", "--name", "group:servers", "--value", "nothing").split()[1]
			member = rules("m1", "rule-member", "--value", "servers", "--name", "machine:" + m1_machine).split()[1]
			until("i: M1, in a group given nothing, still runs M2's verbs", lambda: not m1_at_m2())
			if "is in the group servers" not in rules("m1", "rule-list"):
				raise failed("i: the group's member is not listed: %r" % rules("m1", "rule-list"))
			rc, out = cli("m1", "rule-member-remove", "--id", keeper)
			if rc == 0:
				raise failed("i: the member that alone kept the person was taken out")
			rules("m1", "rule-member-remove", "--id", member)
			until("i: M1 out of the group may still not run M2's verbs", m1_at_m2)
			rules("m1", "rule-remove", "--id", taken)
			rules("m1", "rule-default", "--value", "none")
			print("livecheck: i: groups name people and machines, and the one keeping a person stays")

			# j: AN EXCEPTION TO A BAN, sec 1935.
			rules("m1", "rule-default", "--value", "allow")
			until("j: all allowed, M1 may not run M2's verbs", m1_at_m2)
			ban = rules("m1", "rule-add", "--name", "machine:all", "--value", "nothing").split()[1]
			until("j: every machine banned, M1 still runs M2's verbs", lambda: not m1_at_m2())
			still = rules("m1", "rule-add", "--name", "machine:" + m1_machine, "--value", "still-manage").split()[1]
			if "may still manage everything" not in rules("m1", "rule-list"):
				raise failed("j: the exception is not listed as one: %r" % rules("m1", "rule-list"))
			until("j: banned but excepted, M1 may not run M2's verbs", m1_at_m2)
			rules("m1", "rule-remove", "--id", still)
			until("j: the exception ended, M1 still runs M2's verbs", lambda: not m1_at_m2())
			rules("m1", "rule-remove", "--id", ban)
			out = rules("m1", "rule-default", "--value", "default")
			if "everything is allowed" not in out or "as nobody chose otherwise" not in out:
				raise failed("j: following the host again said %r" % out)
			until("j: following the host, M1 may not run M2's verbs", m1_at_m2)
			print("livecheck: j: a ban on every machine, excepted for one, and the host's start again")
			print("livecheck: one's machines by one rule: passed")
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
