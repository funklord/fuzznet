#!/usr/bin/env python3
r"""The node's command line against a running node: `make livecheck`, sec 1583.

    a  --version says the face's name and version; --help is on stdout with
       status 0 and lists the commands; no command is status 1, its usage on
       stderr
    b  `status` by --node-socket names this user's key; by the face's
       variable, FUZZNET_NODE_SOCKET, the same
    c  a setting read, set and read back as this host's own
    d  `search --text`, `peer-list` and `library-list` answer a fresh host
    e  a command nobody knows is status 1 with the usage; a node not there is
       said with the face's name before the words
    f  `search --text kind:audio/ogg` lists a file the library holds by its
       kind alone, and another kind lists nothing (sec 1590); its words
       with its kind left out find nothing, with another kind's, it (1591);
       `library-list --kind` lists that kind alone, `audio` every audio/
       kind, case aside, and a kind none has said so (sec 2016)
    g  `notes-labels --labels` splits only at a comma not escaped: `Team\,s`
       is one label holding a comma, `a\\b` one holding a backslash (sec 1702)
    h  `backup --out` and `restore --from`, the passphrase piped (sec 1761), and
       the restore refused unless `--value yes`, saying what it is not for (sec 2035): one
       too short and none refused, the file made anew and only its user's, and
       a fresh host restored from it is the first one, its note and all
    i  `message-mute` and `-unmute` by a contact's name and a group's, and by
       the key `message-muted` lists them with; a name nobody has refused, and
       one two contacts share (sec 1766)
    j  `file-send` of a photograph that says where it was taken sends a copy
       with only that zeroed, and leaves no copy behind; one that says nothing
       of where goes as it is (sec 1779)
    k  `message-edit` of a line sent, by the id `inbox --ids` prints, sends
       `fzn:edit/ID WORDS` after it; one with no words, or no id, refused
       (sec 1783)
    m  `group-send --group ID` sends to a group by its id, as `--to` takes a
       key (fuzzypickles' ask, 2026-12-23)
    n  a node whose program was replaced under it, as an upgrade leaves one
       until it starts again: a refusal says the node is from before the
       upgrade, and the same refusal from one not replaced does not (sec 1969)
    o  a mistake answered with what was wrong and that command's lines, status
       2: a command nobody has with a near guess, an option it does not take
       with the nearest it does, one with no value, a stray word; `help`,
       `help VERB` and `VERB --help` on stdout with status 0, the last two
       that command's lines alone (sec 1982)
    p  refusals that say the true reason: no such group, a group's line with
       message-send, an empty and a too long line, no such contact for inbox,
       call-history by a contact's key, a missing file and a directory sent,
       a file saved over one there, alarm-seen by the whole key, a level that
       is none, a settings prefix that matches nothing, a login removed that
       is none (sec 1982)
    q  done and not what was asked, now refused: a contact renamed by a key no
       contact has, a password made for no login, a rule for a contact's bare
       name (sec 1982)
    r  the next step named: no address, with the config-set line that sets
       it; a setting by its slashes and an address as HOST:PORT taken; unsend
       off, with how it is turned on (sec 1982)

fuzzypickles' end-to-end scenarios drive the same code as `fzp` in some 85
ways (their test/e2e); this holds fuzznet's own build to it.

BOUNDED FROM INSIDE as live_rpc.py is: one deadline, the daemon in its own
process group, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 150.0


def cli(prog, args, env=None, code=0, given=None):
	"""PROG run with ARGS; its stdout, where it ended with CODE."""
	r = subprocess.run([prog] + args, capture_output=True, text=True, timeout=30, env=env, input=given)
	if r.returncode != code:
		raise failed("%s answered %d, not %d:\n%s%s" % (" ".join(args), r.returncode, code, r.stdout,
		                                                r.stderr))
	return r

def names_phases(prog, at, sock, scratch, other):
	"""n1-n7, sec 1983: what a person reads back, they can type in -- a
	machine and a sharer by the name host-list and peer-list print, one
	form of time, a line about a line said as one, a file saved by the
	reference shown, a group's name, a search hit's conversation, and
	(none) for nothing listed."""
	# n6 first, on a host that holds none of them yet.
	for verb in ("alarm-list", "hostup-list", "named-list"):
		if cli(prog, [verb] + at).stdout.strip() != "(none)":
			raise failed("n6: an empty %s said %r" % (verb, cli(prog, [verb] + at).stdout))
	print("livecheck: n6: an empty alarm-list, hostup-list and named-list say (none)")

	# n3: ONE FORM OF TIME, UTC with its Z.
	stamp = re.compile(r"\b20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ\b")
	cli(prog, ["alarm-raise", "--subject", "names", "--kind", "note", "--text", "a test"] + at)
	cli(prog, ["hostup-hold", "--host", "self", "--name", "names", "--seconds", "60"] + at)
	note = cli(prog, ["notes-add", "--title", "Timed", "--text", "first"] + at).stdout.split("id: ")[1].split()[0]
	cli(prog, ["notes-edit", "--id", note, "--text", "second"] + at)
	until = time.monotonic() + 15
	while not cli(prog, ["notes-history", "--id", note] + at).stdout.strip() and time.monotonic() < until:
		time.sleep(0.3)
	for args in (["alarm-list"], ["hostup-list"], ["notes-history", "--id", note]):
		said = cli(prog, args + at).stdout
		if not stamp.search(said) or re.search(r"\b1[6-9]\d{8}\b", said):
			raise failed("n3: %s said its times as %r" % (args[0], said))
	print("livecheck: n3: alarm-list, hostup-list and notes-history give times as inbox does, UTC")

	# n2: A SHARER BY ITS NAME, as peer-list prints it; one two share refused.
	dora = "7c" * 32
	if not ask(sock, "add contact dora " + dora).startswith("ok"):
		raise failed("n2: fixture: no contact dora")
	r = cli(prog, ["notes-list", "--from", "nobody"] + at, code=1)
	if "nobody" not in r.stderr or "64 hex" in r.stderr:
		raise failed("n2: a sharer by no contact's name was answered %r" % r.stderr)
	cli(prog, ["notes-list", "--from", "dora"] + at)
	if not ask(sock, "add contact twin " + "8d" * 32).startswith("ok") \
	   or not ask(sock, "add contact twin " + "9e" * 32).startswith("ok"):
		raise failed("n2: fixture: two contacts named twin")
	r = cli(prog, ["notes-list", "--from", "twin"] + at, code=1)
	if "2 contacts" not in r.stderr:
		raise failed("n2: a sharer's name two contacts share was answered %r" % r.stderr)
	# A NAME TWO CONTACTS SHARE, refused at a send in the node's own words:
	# the contact asked again after the refusal cleared them, and the person
	# read "storage I/O error" (fuzzypickles 20261224T1934Z).
	r = cli(prog, ["message-send", "--to", "twin", "--text", "x"] + at, code=1)
	if "two contacts have that name" not in r.stderr or "storage" in r.stderr:
		raise failed("n2: a send to a name two contacts share was answered %r" % r.stderr)
	print("livecheck: n2: notes --from by a contact's name; none and a shared one refused, a send too")

	# n4: A LINE ABOUT A LINE READ AS ONE, and a file saved by what inbox shows.
	cli(prog, ["message-send", "--to", "dora", "--text", "zebra crossing"] + at)
	line = [ln.split()[0] for ln in cli(prog, ["inbox", "--peer", "dora", "--ids"] + at).stdout.splitlines()
	        if ln.endswith("zebra crossing")]
	if len(line) != 1:
		raise failed("n4: the line sent was listed as %r" % line)
	cli(prog, ["message-react", "--to", "dora", "--id", line[0], "--value", "+1"] + at)
	cli(prog, ["message-reply", "--to", "dora", "--id", line[0], "--text", "on my way"] + at)
	shown = cli(prog, ["inbox", "--peer", "dora"] + at).stdout
	if "fzn:react/" in shown or "fzn:reply/" in shown \
	   or "reacts +1 to %s" % line[0] not in shown or "replies to %s: on my way" % line[0] not in shown:
		raise failed("n4: a reaction and a reply were shown as %r" % shown)
	photo = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "media", "test", "fixture",
	                     "plain.jpg")
	cli(prog, ["file-send", "--to", "dora", "--file", photo] + at)
	files = [ln for ln in cli(prog, ["inbox", "--peer", "dora"] + at).stdout.splitlines() if "plain.jpg" in ln]
	refs = [w for ln in files for w in ln.split() if w.startswith("fzn:file/")]
	if len(files) != 1 or len(refs) != 1 or "file plain.jpg" not in files[0]:
		raise failed("n4: the file was shown as %r" % files)
	out = os.path.join(scratch, "saved.jpg")
	cli(prog, ["file-save", "--ref", refs[0], "--out", out] + at)
	with open(photo, "rb") as f, open(out, "rb") as g:
		if f.read() != g.read():
			raise failed("n4: the file saved by the reference shown is another")
	# WITH WORDS, sec 2290: one line, and its reference still one to save by; they are changed
	# and the file stays; and an export has them.
	sent = cli(prog, ["file-send", "--to", "dora", "--file", photo, "--text", "us, at last"] + at).stdout
	files = [ln for ln in cli(prog, ["inbox", "--peer", "dora", "--ids"] + at).stdout.splitlines() if "us, at last" in ln]
	refs = [w for ln in files for w in ln.split() if w.startswith("fzn:file/")]
	if "with your words" not in sent or len(files) != 1 or len(refs) != 1 or not files[0].endswith(" -- us, at last"):
		raise failed("n4: a file sent with words said %r and was shown as %r" % (sent, files))
	cli(prog, ["file-save", "--ref", refs[0], "--out", os.path.join(scratch, "again.jpg")] + at)
	cli(prog, ["message-edit", "--to", "dora", "--id", files[0].split()[0], "--text", "us, again"] + at)
	export = os.path.join(scratch, "dora.txt")
	cli(prog, ["message-export", "--to", "dora", "--out", export] + at)
	with open(export) as f:
		text = f.read()
	if "[file] plain.jpg, " not in text or " bytes: us, at last" not in text or "us, again" not in text:
		raise failed("n4: a file with words was exported as %r" % text)
	print("livecheck: n4: a reaction, a reply and a file read as such, saved by the reference shown, with words and without")

	# n5: A GROUP'S NAME, and a hit's conversation.
	cli(prog, ["group-create", "--group", "crew"] + at)
	if "group: crew\n" not in cli(prog, ["group-show", "--group", "crew"] + at).stdout:
		raise failed("n5: group-show did not name the group")
	r = cli(prog, ["search", "--text", "zebra"] + at)
	hits = [ln for ln in r.stdout.splitlines() if ln.startswith("line ")]
	if not hits or not all("with dora" in ln for ln in hits):
		raise failed("n5: a line found was not said to be dora's: %r" % r.stdout)
	print("livecheck: n5: group-show names the group, a line found its conversation")

	# n1: A MACHINE BY A NAME host-list prints: none is refused by its name;
	# one of two machines joined, R and A, taken by it.
	r = cli(prog, ["host-lost", "--host", "web"] + at, code=1)
	if "web" not in r.stderr or "host-list" not in r.stderr:
		raise failed("n1: a machine by no name was answered %r" % r.stderr)
	# AND host-machine-own AND estate-fallback (sec 2055), whose words said
	# KEY (64 hex): a name no machine has refused by its name.
	for verb in ("host-machine-own", "estate-fallback"):
		r = cli(prog, [verb, "--host", "web"] + at, code=1)
		if "no machine of yours is named web" not in r.stderr or "64 hex" in r.stderr:
			raise failed("n1: %s by a name no machine has was answered %r" % (verb, r.stderr))

	class run:
		pass

	run.fuzznetd = os.path.join(os.path.dirname(prog), "fuzznetd")
	run.started = []
	run.scratch = scratch
	base = free_slot(47800, 2, 300, 2)
	started = []
	socks = {w: os.path.join(os.path.dirname(sock), "n1" + w) for w in "ra"}
	was = os.environ.get("FZN_MACHINE_ID")
	try:
		for i, who in enumerate("ra"):
			store = os.path.join(scratch, "n1" + who)
			os.mkdir(store)
			os.environ["FZN_MACHINE_ID"] = "names-" + who
			started.append(daemon(run, "n1" + who, store, socks[who], extra=["--udp-port=%d" % (base + i)]))
			until = time.monotonic() + 20
			while not ask(socks[who], "status").startswith("ok ") and time.monotonic() < until:
				time.sleep(0.2)
			for line in ("set setting host net/address 127.0.0.1 %d" % (base + i),
			             "set setting host host/name names_" + who):
				if not ask(socks[who], line).startswith("ok"):
					raise failed("n1: fixture: %s refused %r" % (who, line))
		card = ask(socks["r"], "add peer %s delegable" % ask(socks["a"], "get prekey").split()[1]).split()
		path = os.path.join(scratch, "n1card")
		with open(path, "w") as f:
			f.write(card[-1] + "\n")
		# WHETHER ALL IS WELL, sec 2198, in `status`: a device let in that never answered; then one
		# that does; and what is wrong until it is looked at.
		got = cli(prog, ["status", "--node-socket", socks["r"]]).stdout
		if "unknown" in got or "devices:     1 other, 1 does not answer: " not in got or "which never did\n" not in got or "alarms:      " not in got:
			raise failed("n1: status with a device that never answered: %r" % got)
		if card[0] != "ok" or not ask(socks["a"], "add join " + path).startswith("ok"):
			raise failed("n1: fixture: A did not join by R's card")
		there = ["--node-socket", socks["r"]]
		until = time.monotonic() + 30
		while "valid" not in cli(prog, ["host-list"] + there).stdout and time.monotonic() < until:
			time.sleep(0.3)
		listed = cli(prog, ["host-list"] + there).stdout.split()
		# THE NAME IT PRINTS, whichever: A's own, or its key's head until that comes.
		if len(listed) < 3 or len(listed[2]) != 64 or listed[0] == listed[2]:
			raise failed("n1: fixture: R's host-list never listed A: %r" % listed)
		# HEARD BY ASKING: A has asked R, and R asks nobody before its round, a minute off.
		until = time.monotonic() + 30
		while " answers\n" not in cli(prog, ["host-list"] + there).stdout and time.monotonic() < until:
			time.sleep(0.3)
		cli(prog, ["alarm-raise", "--subject", "test.disk", "--kind", "error", "--text", "a disk fails"] + there)
		got = cli(prog, ["status"] + there).stdout
		if "devices:     1 other, which answers\n" not in got or not re.search(r"alarms:      [0-9]+ to look at \(alarm-list\)\n", got):
			raise failed("n1: status with a device that answers and an alarm: %r" % got)
		if "unknown" in got:
			raise failed("n1: status says what it does not know: %r" % got)
		cli(prog, ["alarm-clear", "--subject", "test.disk"] + there)
		listed = cli(prog, ["host-list"] + there).stdout.split()
		r = cli(prog, ["host-lost", "--host", listed[0], "--value", "none"] + there)
		if not r.stdout.startswith("marked lost on this device: "):
			raise failed("n1: host-lost by the name host-list prints said %r" % r.stdout)
		r = cli(prog, ["host-found", "--host", listed[0]] + there)
		if not r.stdout.startswith("found: "):
			raise failed("n1: host-found by the name host-list prints said %r" % r.stdout)
		r = cli(prog, ["host-machine-own", "--host", listed[0]] + there)
		if r.stdout != "a device of this user's\n":
			raise failed("n1: host-machine-own by the name host-list prints said %r" % r.stdout)
	finally:
		for d in started:
			d.stop()
		if was is None:
			os.environ.pop("FZN_MACHINE_ID", None)
		else:
			os.environ["FZN_MACHINE_ID"] = was
	print("livecheck: n1: a machine by the name host-list prints, host-machine-own too; a name no machine has "
	      "refused as such, estate-fallback's too")


def said(r, *words):
	"""Whether every one of WORDS is in what R wrote, out and err."""
	return all(w in r.stdout + r.stderr for w in words)


def mistakes_phases(prog, at, sock, scratch):
	"""Phases o to r, sec 1982: a mistake said as itself, the true reason,
	nothing done that was not asked, and the next step named."""
	# o: A MISTAKE IS ANSWERED WITH WHAT WAS WRONG.
	r = cli(prog, ["help"])
	if "commands:" not in r.stdout or r.stderr:
		raise failed("o: help said %r" % (r.stdout[:200] + r.stderr[:200]))
	for args in (["help", "message-send"], ["message-send", "--help"] + at):
		r = cli(prog, args)
		if not r.stdout.startswith("  message-send ") or "  status" in r.stdout or r.stderr:
			raise failed("o: %s said %r" % (" ".join(args), r.stdout[:300]))
	r = cli(prog, ["peer-requests"] + at, code=2)
	if not said(r, "no command peer-requests", "did you mean", "peer-request-list") or len(r.stderr) > 400:
		raise failed("o: a command misspelt said %r" % r.stderr[:500])
	r = cli(prog, ["message-send", "--too", "x", "--text", "hi"] + at, code=2)
	if not said(r, "message-send does not take --too", "--to?", "  message-send --to") or "  status" in r.stderr:
		raise failed("o: an option misspelt said %r" % r.stderr[:500])
	r = cli(prog, ["message-send", "--text", "hi"] + at + ["--to"], code=2)
	if not said(r, "--to needs a value"):
		raise failed("o: an option with no value said %r" % r.stderr[:300])
	r = cli(prog, ["status", "extra"] + at, code=2)
	if not said(r, "takes no word \"extra\""):
		raise failed("o: a stray word said %r" % r.stderr[:300])
	cli(prog, ["help", "peer-requests"], code=2)
	print("livecheck: o: mistakes said as themselves with their command's lines, help by command")

	# p: THE TRUE REASON.
	bo = "7c" * 32
	if not ask(sock, "add contact bo " + bo).startswith("ok"):
		raise failed("p: fixture: no contact")
	cli(prog, ["group-create", "--group", "pals"] + at)
	checks = [
		(["group-add-member", "--group", "nosuch", "--peer", "bo"], 1, "no such group"),
		(["message-send", "--to-group", "pals", "--text", "hi"], 2, "group-send"),
		(["message-send", "--to", "bo", "--text", ""], 2, "empty"),
		(["message-send", "--to", "bo", "--text", "a" * 70000], 1, "at most"),
		(["inbox", "--peer", "nosuch"], 1, "no such contact"),
		(["file-send", "--to", "bo", "--file", os.path.join(scratch, "none")], 1, "No such file"),
		(["file-send", "--to", "bo", "--file", scratch], 1, "a directory"),
		(["file-send", "--to", "bo", "--file", os.path.join(scratch, "none"), "--text", "a" * 245], 1, "at most 244 bytes"),
		(["file-save", "--ref", "x", "--out", scratch], 1, "there already"),
		(["alarm-raise", "--subject", "s", "--kind", "bad", "--text", "t"], 2, "--kind is critical"),
		(["config-schema", "--key", "net.zz"], 1, "no setting's key begins with net.zz"),
		(["login-remove", "--name", "nobody"], 1, "no login"),
	]
	for args, code, want in checks:
		r = cli(prog, args + at, code=code)
		if want not in r.stderr:
			raise failed("p: %s said %r, not %r" % (" ".join(args)[:80], r.stderr[:300], want))
	if "no calls with" not in cli(prog, ["call-history", "--peer", bo] + at).stdout:
		raise failed("p: call-history by a contact's key was not answered")
	if cli(prog, ["call-history"] + at).stdout != "no calls\n":
		raise failed("p: call-history of everybody was not answered")
	me = [ln.split()[2] for ln in cli(prog, ["status"] + at).stdout.splitlines() if ln.startswith("host pubkey:")]
	cli(prog, ["alarm-raise", "--subject", "probe", "--kind", "note", "--text", "t"] + at)
	cli(prog, ["alarm-seen", "--subject", "probe", "--host", me[0]] + at)
	if "(seen)" not in cli(prog, ["alarm-list"] + at).stdout:
		raise failed("p: an alarm seen by the whole key is not seen")
	cli(prog, ["alarm-clear", "--subject", "probe"] + at)
	print("livecheck: p: refusals say the true reason, a contact and a machine by the key")

	# q: NOTHING DONE THAT WAS NOT ASKED.
	nobody = "3d" * 32
	r = cli(prog, ["peer-rename", "--host", nobody, "--name", "cy"] + at, code=1)
	if "no contact has the key" not in r.stderr or "cy " in cli(prog, ["peer-list"] + at).stdout:
		raise failed("q: a key no contact has was renamed: %r" % r.stderr[:300])
	r = cli(prog, ["login-password", "--name", "nobody", "--value", "new"] + at, code=1)
	if r.stdout or "no login" not in r.stderr:
		raise failed("q: a password was made for no login: %r" % (r.stdout + r.stderr))
	r = cli(prog, ["rule-add", "--name", "bo", "--value", "look"] + at, code=2)
	if not said(r, "fuzznet:" + bo, "login:bo") or "rule\t" in r.stdout:
		raise failed("q: a rule for a contact's bare name said %r" % (r.stdout + r.stderr))
	print("livecheck: q: a rename, a password and a rule nobody asked for refused")

	# r: THE NEXT STEP NAMED.
	cli(prog, ["config-clear", "--key", "net.address"] + at)
	r = cli(prog, ["contact-card-show"] + at, code=1)
	if "config-set --key net.address --value HOST:PORT" not in r.stderr:
		raise failed("r: no address said %r" % r.stderr[:300])
	cli(prog, ["config-set", "--key", "net/address", "--value", "127.0.0.1:7999"] + at)
	if not cli(prog, ["config-get", "--key", "net.address"] + at).stdout.startswith("127.0.0.1 7999 "):
		raise failed("r: net/address HOST:PORT was not set as net.address HOST PORT")
	cli(prog, ["config-clear", "--key", "net/address"] + at)
	if "host.name" not in cli(prog, ["help", "config-set"]).stdout:
		raise failed("r: config-set's lines say nothing of how a machine is named")
	cli(prog, ["config-set", "--key", "message.unsend", "--value", "off"] + at)
	r = cli(prog, ["message-unsend", "--to", "bo", "--id", "0" * 32] + at, code=1)
	cli(prog, ["config-set", "--key", "message.unsend", "--value", "on"] + at)
	if "config-set --key message.unsend --value on" not in r.stderr:
		raise failed("r: unsend off said %r" % r.stderr[:300])
	print("livecheck: r: an address, a setting and unsend each said with the step that changes them")


def main(argv):
	if len(argv) != 3:
		print("usage: live_node_cli.py PATH_TO_FUZZNETD PATH_TO_FUZZNET_CLI", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	prog = os.path.abspath(argv[2])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "s")
		sock = os.path.join(sock_dir, "s")
		os.mkdir(store)
		d = None
		try:
			r = cli(prog, ["--version"])
			if not r.stdout.startswith("fuzznet "):
				raise failed("a: --version said %r" % r.stdout)
			r = cli(prog, ["--help"])
			if "commands:" not in r.stdout or "  status\n" not in r.stdout or r.stderr \
			   or "FUZZNET_NODE_SOCKET" not in r.stdout:
				raise failed("a: --help said %r" % r.stdout[:200])
			r = cli(prog, [], code=2)
			if "usage:" not in r.stderr or " help" not in r.stderr or len(r.stderr.splitlines()) > 3:
				raise failed("a: no command said %r" % r.stderr[:200])
			print("livecheck: a: --version, --help on stdout, and no command a usage")

			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			d = daemon(run, "s0", store, sock)
			r = cli(prog, ["status", "--node-socket", sock])
			key = [ln for ln in r.stdout.splitlines() if ln.startswith("user pubkey: ")]
			if len(key) != 1 or len(key[0].split()[2]) != 64:
				raise failed("b: status said %r" % r.stdout)
			env = dict(os.environ, FUZZNET_NODE_SOCKET=sock)
			if cli(prog, ["status"], env=env).stdout != r.stdout:
				raise failed("b: status by FUZZNET_NODE_SOCKET differed from status by the flag")
			print("livecheck: b: status names this user's key, by the flag and by the variable")

			at = ["--node-socket", sock]
			before = cli(prog, ["config-get", "--key", "message.unsend"] + at).stdout
			cli(prog, ["config-set", "--key", "message.unsend", "--value", "true"] + at)
			after = cli(prog, ["config-get", "--key", "message.unsend"] + at).stdout
			if "[this host]" not in after or after == before:
				raise failed("c: a setting read %r, then %r once set" % (before, after))
			print("livecheck: c: a setting read %r, set, and read back %r" % (before.strip(),
			                                                                  after.strip()))
			# A SPARE'S MARK, sec 2055: the hosts view's `spare/written/` and the
			# first 32 hex of the spare's key, kept at this host and read back.
			mark = "spare.written." + "0b" * 16
			cli(prog, ["config-set", "--key", mark, "--value", "shown"] + at)
			cli(prog, ["config-set", "--key", mark, "--value", "written"] + at)
			until = time.monotonic() + 5
			got = cli(prog, ["config-get", "--key", mark] + at).stdout
			while "written" not in got and time.monotonic() < until:
				time.sleep(0.3)
				got = cli(prog, ["config-get", "--key", mark] + at).stdout
			if "written" not in got or "[this host]" not in got:
				raise failed("c: a spare's mark set written read %r" % got)
			print("livecheck: c: a spare's mark kept at this host: %r" % got.strip())

			for args in (["search", "--text", "probe"], ["peer-list"], ["library-list"]):
				cli(prog, args + at)
			print("livecheck: d: search, peer-list and library-list answered a fresh host")

			# f: a search as typed (sec 1590): a file in the library listed by
			# its kind alone, and not by a kind it is not.
			song = os.path.join(scratch, "harbour.ogg")
			with open(song, "wb") as f:
				f.write(os.urandom(3000))
			r = cli(prog, ["blob-add", "--file", song, "--private"] + at)
			said = dict(ln.split(":", 1) for ln in r.stdout.splitlines()[:2])
			root, key = said["root"].strip(), said["key"].strip()
			cli(prog, ["library-add", "--root", root, "--key", key, "--name", "harbour.ogg", "--kind",
			           "audio/ogg", "--size", "3000"] + at)
			deadline = time.monotonic() + 20.0
			while True:
				r = cli(prog, ["search", "--text", "kind:audio/ogg"] + at)
				if "harbour.ogg" in r.stdout or time.monotonic() > deadline:
					break
				time.sleep(0.5)
			if not any(ln.startswith("file ") and "harbour.ogg" in ln for ln in r.stdout.splitlines()):
				raise failed("f: kind:audio/ogg alone listed %r" % r.stdout)
			r = cli(prog, ["search", "--text", "kind:image/jpeg"] + at)
			if "harbour.ogg" in r.stdout or "nothing found" not in r.stdout:
				raise failed("f: kind:image/jpeg listed %r" % r.stdout)
			# AN EXCLUSION BESIDE WORDS (sec 1591): the song by its name, not
			# when its kind is left out, and still when another kind is.
			r = cli(prog, ["search", "--text", "harbour -kind:audio/ogg"] + at)
			if "harbour.ogg" in r.stdout:
				raise failed("f: harbour -kind:audio/ogg listed %r" % r.stdout)
			r = cli(prog, ["search", "--text", "harbour -kind:image/jpeg"] + at)
			if "harbour.ogg" not in r.stdout:
				raise failed("f: harbour -kind:image/jpeg listed %r" % r.stdout)
			# LIBRARY-LIST --KIND (sec 2016): taken and not used, it listed
			# every file whatever kind was asked.
			other = os.path.join(scratch, "pier.jpg")
			with open(other, "wb") as f:
				f.write(os.urandom(2000))
			r = cli(prog, ["blob-add", "--file", other, "--private"] + at)
			said = dict(ln.split(":", 1) for ln in r.stdout.splitlines()[:2])
			cli(prog, ["library-add", "--root", said["root"].strip(), "--key", said["key"].strip(), "--name",
			           "pier.jpg", "--kind", "image/jpeg", "--size", "2000"] + at)
			r = cli(prog, ["library-list"] + at)
			if "harbour.ogg" not in r.stdout or "pier.jpg" not in r.stdout:
				raise failed("f: library-list listed %r" % r.stdout)
			for kind, want, not_want in (("audio/ogg", "harbour.ogg", "pier.jpg"), ("audio", "harbour.ogg", "pier.jpg"),
			                             ("IMAGE/JPEG", "pier.jpg", "harbour.ogg")):
				r = cli(prog, ["library-list", "--kind", kind] + at)
				if want not in r.stdout or not_want in r.stdout:
					raise failed("f: library-list --kind %s listed %r" % (kind, r.stdout))
			r = cli(prog, ["library-list", "--kind", "video"] + at)
			if "harbour.ogg" in r.stdout or "pier.jpg" in r.stdout or "no file of kind video, of 2 in the library" not in r.stdout:
				raise failed("f: library-list --kind video listed %r" % r.stdout)
			# WHETHER EVERYTHING IS SAFE, sec 2205: one node's files are on one device alone.
			r = subprocess.run([prog, "library-copies"] + at, capture_output=True, text=True, timeout=60)
			if r.returncode != 1 or "2 of 2 files on one device alone, 0 on none" not in r.stdout:
				raise failed("f: library-copies said %r, rc %d" % (r.stdout, r.returncode))
			# WHAT WOULD GO WITH ONE MACHINE, sec 2215: this one's name, and one nobody has.
			key = re.search(r"^host pubkey: *([0-9a-f]{64})", cli(prog, ["status"] + at).stdout, re.M).group(1)
			r = subprocess.run([prog, "library-copies", "--host", key] + at, capture_output=True, text=True, timeout=60)
			if r.returncode != 1 or "2 of 2 files are on" not in r.stdout or "harbour.ogg" not in r.stdout:
				raise failed("f: library-copies --host said %r, rc %d" % (r.stdout + r.stderr, r.returncode))
			r = subprocess.run([prog, "library-copies", "--host", "7" * 64] + at, capture_output=True, text=True, timeout=60)
			if r.returncode != 0 or "nothing is on" not in r.stdout:
				raise failed("f: a machine that has nothing alone said %r, rc %d" % (r.stdout + r.stderr, r.returncode))
			r = subprocess.run([prog, "blob-remove", "--root", said["root"].strip()] + at, capture_output=True,
			                   text=True, timeout=60)
			if r.returncode != 1 or "removed here it is gone" not in r.stdout + r.stderr:
				raise failed("f: the only copy was removed as any other: %r, rc %d" % (r.stdout + r.stderr, r.returncode))
			r = cli(prog, ["job-list"] + at)
			if not r.stdout.strip():
				raise failed("f: job-list said nothing")
			print("livecheck: f: a file listed by its kind alone, and its words with a kind left out; "
			      "library-list by a kind and by its first part")

			# g: LABELS AS THE WINDOW READS THEM (sec 1702).
			r = cli(prog, ["notes-add", "--title", "Labelled"] + at)
			ids = [ln.split()[1] for ln in r.stdout.splitlines() if ln.startswith("id: ")]
			if len(ids) != 1:
				raise failed("g: notes-add said %r" % r.stdout)
			r = cli(prog, ["notes-labels", "--id", ids[0], "--labels", "Team\\,s, Work ,a\\\\b"] + at)
			labels = sorted(ln[len("label: "):] for ln in r.stdout.splitlines() if ln.startswith("label: "))
			if labels != ["Team,s", "Work", "a\\b"]:
				raise failed("g: the labels were set as %r" % labels)
			print("livecheck: g: a label holding a comma and one holding a backslash set whole")

			# h: THE HOST IN ONE FILE (sec 1761).
			file = os.path.join(scratch, "kept")
			me = [ln for ln in cli(prog, ["status"] + at).stdout.splitlines() if "pubkey" in ln]
			cli(prog, ["backup", "--out", file] + at, code=1, given="too short\n")
			cli(prog, ["backup", "--out", file] + at, code=1, given="")
			if os.path.exists(file):
				raise failed("h: a passphrase refused left a file")
			cli(prog, ["backup", "--out", file] + at, given="correct horse battery\n")
			if os.stat(file).st_mode & 0o777 != 0o600:
				raise failed("h: the backup is anybody's to read")
			second, sock2 = os.path.join(scratch, "s2"), os.path.join(sock_dir, "s2")
			os.mkdir(second)
			d2 = daemon(run, "s2", second, sock2)
			try:
				there = ["--node-socket", sock2]
				# SAID FIRST, sec 2035: without --value yes nothing is restored.
				if "lost or stolen" not in cli(prog, ["restore", "--from", file] + there, code=1, given="correct horse battery\n").stdout:
					raise failed("h: a restore not confirmed did not say what it is not for")
				cli(prog, ["restore", "--from", file, "--value", "yes"] + there, code=1, given="wrong horse battery\n")
				cli(prog, ["restore", "--from", file, "--value", "yes"] + there, given="correct horse battery\n")
				until = time.monotonic() + 20
				while True:
					r = subprocess.run([prog, "status"] + there, capture_output=True, text=True, timeout=30)
					if me and [ln for ln in r.stdout.splitlines() if "pubkey" in ln] == me:
						break
					if time.monotonic() > until:
						raise failed("h: restored, it says %r, not %r" % (r.stdout, me))
					time.sleep(0.2)
				if "Labelled" not in cli(prog, ["notes-list"] + there).stdout:
					raise failed("h: the restored host has not its note")
			finally:
				d2.stop()
			print("livecheck: h: backed up into one file and restored, by the command line")

			# i: MUTED BY NAME (sec 1766, fzp's ask): a contact and a group, listed
			# with their keys, let go by name and by the key listed; a name two
			# contacts share refused, the key taken.
			carol, other = "5a" * 32, "6b" * 32
			if not ask(sock, "add contact carol " + carol).startswith("ok"):
				raise failed("i: fixture: no contact")
			cli(prog, ["group-create", "--group", "family"] + at)
			if "(nothing muted)" not in cli(prog, ["message-muted"] + at).stdout:
				raise failed("i: a fresh host lists something muted")
			# LET GO WHAT IS NOT MUTED: no error, as a window's Unmute twice.
			cli(prog, ["message-unmute", "--to", "carol"] + at)
			cli(prog, ["message-mute", "--to", "carol"] + at)
			cli(prog, ["message-mute", "--to-group", "family"] + at)
			listed = sorted(ln.split()[0] + " " + ln.split()[1] for ln in
			                cli(prog, ["message-muted"] + at).stdout.splitlines())
			if len(listed) != 2 or listed[0] != "@family key=" + listed[0].split("key=")[1] \
			   or listed[1] != "carol key=" + carol[:48]:
				raise failed("i: muted listed %r" % listed)
			family = listed[0].split("key=")[1]
			cli(prog, ["message-unmute", "--to", "carol"] + at)
			cli(prog, ["message-unmute", "--to-group", family] + at)
			if "(nothing muted)" not in cli(prog, ["message-muted"] + at).stdout:
				raise failed("i: unmuted by name and by key, still muted")
			# HOW LONG LINES STAY (sec 2160): said, set by a time as a person writes it, kept again.
			for value, want in ((None, "your devices: lines stay\ntheir devices: nothing said\n"),
			                    ("1d", "your devices: lines go 1 day after they are written\n"),
			                    ("90m", "your devices: lines go 90 minutes after they are written\n"),
			                    ("off", "your devices: lines stay\n")):
				said = cli(prog, ["message-fade", "--to", "carol"] + (["--value", value] if value else []) + at).stdout
				if not said.startswith(want):
					raise failed("i: message-fade %s said %r" % (value, said))
			for value in ("4m", "2y", "1", "53w", "1dd"):
				cli(prog, ["message-fade", "--to", "carol", "--value", value] + at, code=2)
			said = cli(prog, ["message-fade", "--to-group", "family", "--value", "1w"] + at).stdout
			if said != ("your devices: lines go 7 days after they are written\n"
			            "the group's admins: said to go after 7 days, which nothing can hold them to\n"):
				raise failed("i: a group's message-fade said %r" % said)
			if "no contact" not in cli(prog, ["message-mute", "--to", "nobody"] + at, code=1).stderr:
				raise failed("i: a name nobody has was not refused as such")
			if ask(sock, "add contact carol " + other).startswith("ok"):
				r = cli(prog, ["message-mute", "--to", "carol"] + at, code=1)
				if "2 contacts" not in r.stderr:
					raise failed("i: a shared name was not refused: %r" % r.stderr)
				cli(prog, ["message-mute", "--to", other] + at)
				if cli(prog, ["message-muted"] + at).stdout.split() != ["carol", "key=" + other[:48]]:
					raise failed("i: the one of two named by its key was not the one muted")
			# FOR A TIME, sec 2153: said until when, and listed so.
			said = cli(prog, ["message-mute", "--to-group", "family", "--for", "8h"] + at).stdout
			line = [ln for ln in cli(prog, ["message-muted"] + at).stdout.splitlines() if ln.startswith("@family")]
			if " is muted until 20" not in said or len(line) != 1 or " until 20" not in line[0]:
				raise failed("i: muted for eight hours: %r, listed %r" % (said, line))
			if "takes a time" not in cli(prog, ["message-mute", "--to-group", "family", "--for", "soon"] + at,
			                             code=2).stderr:
				raise failed("i: a time that is none was taken")
			cli(prog, ["message-unmute", "--to-group", "family"] + at)
			# ON THIS DEVICE ONLY, sec 2180: said and listed so; muted on all of them, heard on this one.
			for argv, says, lists in ((["message-mute", "--here"], "@family is muted on this device", "(this device only)"),
			                          (["message-mute"], "@family is muted on all your devices", ""),
			                          (["message-unmute", "--here"], "@family is not muted on this device", None),
			                          (["message-unmute"], "@family is not muted on any of your devices", None)):
				said = cli(prog, argv[:1] + ["--to-group", "family"] + argv[1:] + at).stdout.strip()
				line = [ln for ln in cli(prog, ["message-muted"] + at).stdout.splitlines() if ln.startswith("@family")]
				if said != says or (line != [] if lists is None else len(line) != 1 or ("(this device only)" in line[0]) != bool(lists)):
					raise failed("i: %s: %r, listed %r" % (" ".join(argv), said, line))
			# KEPT AT THE TOP, sec 2145: a group, listed with its key and let go;
			# what is muted is not in it, nor it in what is muted.
			if "(nothing pinned)" not in cli(prog, ["message-pinned"] + at).stdout:
				raise failed("i: a fresh host keeps something at the top")
			cli(prog, ["message-pin", "--to-group", "family"] + at)
			if cli(prog, ["message-pinned"] + at).stdout.split() != ["@family", "key=" + family] \
			   or "@family" in cli(prog, ["message-muted"] + at).stdout:
				raise failed("i: kept at the top: %r" % cli(prog, ["message-pinned"] + at).stdout)
			cli(prog, ["message-unpin", "--to-group", family] + at)
			if "(nothing pinned)" not in cli(prog, ["message-pinned"] + at).stdout:
				raise failed("i: taken down, and still at the top")
			# PUT AWAY, sec 2168: by name, listed with its key, brought back by it.
			if "(nothing put away)" not in cli(prog, ["message-away"] + at).stdout:
				raise failed("i: a fresh host has something put away")
			said = cli(prog, ["message-put-away", "--to-group", "family"] + at).stdout
			if "put away on all your devices" not in said \
			   or cli(prog, ["message-away"] + at).stdout.split() != ["@family", "key=" + family]:
				raise failed("i: put away: %r, %r" % (said, cli(prog, ["message-away"] + at).stdout))
			cli(prog, ["message-bring-back", "--to-group", family] + at)
			if "(nothing put away)" not in cli(prog, ["message-away"] + at).stdout:
				raise failed("i: brought back, and still put away")
			print("livecheck: i: muted and unmuted by name and by key, a shared name refused")

			# m: A GROUP SENT TO BY ITS ID (fzp's ask, 20261223T2145Z), as --to takes a key.
			# `ok TOTAL FROM NAME,COUNT,ID,ADMIN,LINES ...`: the id third.
			gid = [w.split(",")[2] for w in ask(sock, "list group").split() if w.startswith("family,")]
			if len(gid) != 1 or len(gid[0]) != 64:
				raise failed("m: fixture: the group's id was %r" % gid)
			cli(prog, ["group-send", "--group", gid[0], "--text", "by-id"] + at)
			if "by-id" not in cli(prog, ["group-lines", "--group", gid[0]] + at).stdout:
				raise failed("m: the line sent by the group's id is not among its lines")
			print("livecheck: m: a group sent to by its id")

			mistakes_phases(prog, at, sock, scratch)

			# j: A PHOTOGRAPH SENT FROM THE COMMAND LINE SAYS NOTHING OF WHERE (sec
			# 1779, as the window since sec 1773): the copy the node keeps for the
			# line is the photograph with its place written over, and nothing
			# else changed; one that says nothing of where goes as it is.
			here = os.path.dirname(os.path.abspath(__file__))
			photo = os.path.join(here, "..", "media", "test", "fixture", "photo.jpg")
			plain = os.path.join(here, "..", "media", "test", "fixture", "plain.jpg")
			cache = os.path.join(scratch, "cache")
			sent_env = dict(os.environ, XDG_CACHE_HOME=cache)
			r = cli(prog, ["file-send", "--to", other, "--file", photo] + at, env=sent_env)
			if "without where it was taken" not in r.stdout:
				raise failed("j: a photograph that says where was sent as %r" % r.stdout)
			if os.path.isdir(os.path.join(cache, "fuzznet")) and os.listdir(os.path.join(cache, "fuzznet")):
				raise failed("j: the copy sent was left in the cache")
			r = cli(prog, ["file-send", "--to", other, "--file", plain] + at, env=sent_env)
			if "without where" in r.stdout:
				raise failed("j: a photograph saying nothing of where was said to be cleaned")
			refs = [ln[ln.index("fzn:file/"):] for ln in cli(prog, ["inbox", "--peer", other] + at).stdout.splitlines()
			        if "fzn:file/" in ln and "photo.jpg" in ln]
			if not refs:
				raise failed("j: the photograph's line was not in the conversation")
			root, key = refs[0][len("fzn:file/"):].split("/")[:2]
			out = os.path.join(scratch, "as-sent.jpg")
			cli(prog, ["blob-export", "--root", root, "--key", key, "--out", out] + at)
			with open(photo, "rb") as f:
				was = f.read()
			with open(out, "rb") as f:
				went = f.read()
			changed = [i for i in range(len(was)) if i < len(went) and was[i] != went[i]]
			if len(went) != len(was) or not changed or any(went[i] for i in changed) \
			   or was.find(b"GPS") != went.find(b"GPS"):
				raise failed("j: what went is not the photograph with only its place zeroed "
				             "(%d of %d bytes, %d changed)" % (len(went), len(was), len(changed)))
			print("livecheck: j: a photograph sent from the command line went without where it was taken")

			# j2: A NAME HIDING HOW IT ENDS (sec 2086, as the window since sec 2071): sent under
			# its name with U+202E taken out, and said so -- it was refused for "control characters".
			hiding = os.path.join(scratch, "10 report\u202efdp.txt")
			with open(hiding, "w") as f:
				f.write("words\n")
			r = cli(prog, ["file-send", "--to", other, "--file", hiding] + at)
			if "sent 10 reportfdp.txt " not in r.stdout or "\u202e" in r.stdout:
				raise failed("j2: a name holding U+202E was sent as %r" % r.stdout)
			if not any("fzn:file/" in ln and "reportfdp.txt" in ln and "\u202e" not in ln
			           for ln in cli(prog, ["inbox", "--peer", other] + at).stdout.splitlines()):
				raise failed("j2: the line went under no name without U+202E")
			print("livecheck: j2: a name hiding how it ends sent without what hides it, and said")

			# j3: A NAME PAST 64 BYTES (sec 2106): shortened as the window shortens it, the end of
			# its stem gone and its extension kept, and said -- it was refused.
			longname = os.path.join(scratch, "PXL_20261224_031522847.PORTRAIT.ORIGINAL_EXPOSURE_BRACKETED_SEQUENCE_ok.txt")
			with open(longname, "w") as f:
				f.write("words\n")
			r = cli(prog, ["file-send", "--to", other, "--file", longname] + at)
			if "sent PXL_20261224_031522847.PORTRAIT.ORIGINAL_EXPOSURE_BRACKETED_.txt " not in r.stdout \
			   or "its name shortened to fit" not in r.stdout:
				raise failed("j3: a name past 64 bytes was sent as %r %r" % (r.stdout, r.stderr))
			print("livecheck: j3: a name past 64 bytes shortened as the window does, and said")

			# k: A LINE SAID AGAIN (sec 1783), by the id the listing prints.
			cli(prog, ["message-send", "--to", other, "--text", "see you at 8"] + at)
			ids = [ln.split()[0] for ln in cli(prog, ["inbox", "--peer", other, "--ids"] + at).stdout.splitlines()
			       if ln.endswith("see you at 8")]
			if len(ids) != 1 or len(ids[0]) != 32:
				raise failed("k: the line sent was listed with ids %r" % ids)
			cli(prog, ["message-edit", "--to", other, "--id", ids[0]] + at, code=2)
			cli(prog, ["message-edit", "--to", other, "--text", "at 9 then"] + at, code=2)
			cli(prog, ["message-edit", "--to", other, "--id", ids[0], "--text", "at 9 then"] + at)
			if not any(ln.endswith("edits %s: at 9 then" % ids[0])
			           for ln in cli(prog, ["inbox", "--peer", other] + at).stdout.splitlines()):
				raise failed("k: the edit was not sent after the line it names")
			print("livecheck: k: a line edited from the command line, by its id; no words or no id refused")

			# l: A KEEP TAKEOUT FROM ITS TOP, sec 1853, pictures and all.
			keep = os.path.join(scratch, "Takeout", "Keep")
			os.makedirs(keep)
			picture = os.urandom(300000)
			with open(os.path.join(keep, "p.jpg"), "wb") as f:
				f.write(picture)
			with open(os.path.join(keep, "Sea.json"), "w") as f:
				f.write('{"title":"Sea","textContent":"salt","createdTimestampUsec":1700000000888000,'
				        '"attachments":[{"filePath":"p.jpeg","mimetype":"image/jpeg"}]}')
			out = cli(prog, ["notes-import", "--file", os.path.dirname(keep)] + at).stdout
			if "imported 1 note(s)" not in out or "attachments" in out:
				raise failed("l: a Takeout's import said %r" % out)

			def under(parent):
				return [r.split(",") for r in ask(sock, "list note " + parent).split()[3:]]
			folder = out.split("id: ")[1].split()[0]
			note = under(folder)
			files = under(note[0][0]) if len(note) == 1 else []
			if len(files) != 1 or files[0][5] != "p.jpeg":
				raise failed("l: under the note is %r" % files)
			back = os.path.join(scratch, "back")
			cli(prog, ["notes-file", "--id", files[0][0], "--out", back] + at)
			with open(back, "rb") as f:
				if f.read() != picture:
					raise failed("l: the picture came back another")
			cli(prog, ["notes-import", "--file", os.path.dirname(keep)] + at)
			if len(under(note[0][0])) != 1:
				raise failed("l: imported again, the picture is there twice")
			print("livecheck: l: a Keep Takeout imported from its top, its picture under its note, whole, and once")

			# n: THE NODE FROM BEFORE THE UPGRADE, sec 1969: a copy of fuzznetd
			# beside it, where programs run (/dev/shm is noexec), replaced
			# under its process as a package upgrade does.
			old = "%s.upgraded-%d" % (run.fuzznetd, os.getpid())
			up_store, up_sock = os.path.join(scratch, "up"), os.path.join(sock_dir, "up")
			os.mkdir(up_store)
			was = run.fuzznetd
			subprocess.run(["cp", was, old], check=True)
			run.fuzznetd = old
			u = None
			try:
				command(run, ["--fuzznet-dir=" + up_store, "--new-root"], None)
				u = daemon(run, "up", up_store, up_sock)
				refused = ["estate-root-add", "--key", "zz", "--node-socket", up_sock]
				r = cli(prog, refused, code=1)
				if "before the upgrade" in r.stderr:
					raise failed("n: a node not replaced was said to be from before the upgrade: %r" % r.stderr)
				os.unlink(old)
				with open(old, "w") as f:
					f.write("the next release\n")
				r = cli(prog, refused, code=1)
				if "from before the upgrade: %s was replaced" % old not in r.stderr or "error: " not in r.stderr:
					raise failed("n: a node whose program was replaced said %r" % r.stderr)
			finally:
				run.fuzznetd = was
				if u:
					u.stop()
				if os.path.exists(old):
					os.unlink(old)
			print("livecheck: n: a node replaced under itself is said to be from before the upgrade, one not is not")

			names_phases(prog, at, sock, scratch, other)
			r = cli(prog, ["nosuchcommand"] + at, code=2)
			if "no command nosuchcommand" not in r.stderr or len(r.stderr.splitlines()) > 3:
				raise failed("e: an unknown command said %r" % r.stderr[:200])
			r = cli(prog, ["status", "--node-socket", os.path.join(sock_dir, "none")], code=1)
			if not r.stderr.startswith("fuzznet: "):
				raise failed("e: a node not there was said %r" % r.stderr[:200])
			print("livecheck: e: an unknown command said as none, a missing node said as fuzznet's")
		except (failed, TimeoutError, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			if d:
				d.stop()
	print("livecheck: the node's command line reads what a running node says")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
