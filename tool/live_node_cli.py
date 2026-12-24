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
       with its kind left out find nothing, with another kind's, it (1591)
    g  `notes-labels --labels` splits only at a comma not escaped: `Team\,s`
       is one label holding a comma, `a\\b` one holding a backslash (sec 1702)
    h  `backup --out` and `restore --from`, the passphrase piped (sec 1761): one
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

fuzzypickles' end-to-end scenarios drive the same code as `fzp` in some 85
ways (their test/e2e); this holds fuzznet's own build to it.

BOUNDED FROM INSIDE as live_rpc.py is: one deadline, the daemon in its own
process group, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 90.0


def cli(prog, args, env=None, code=0, given=None):
	"""PROG run with ARGS; its stdout, where it ended with CODE."""
	r = subprocess.run([prog] + args, capture_output=True, text=True, timeout=30, env=env, input=given)
	if r.returncode != code:
		raise failed("%s answered %d, not %d:\n%s%s" % (" ".join(args), r.returncode, code, r.stdout,
		                                                r.stderr))
	return r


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
			r = cli(prog, [], code=1)
			if "usage:" not in r.stderr:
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
			print("livecheck: f: a file listed by its kind alone, and its words with a kind left out")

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
				cli(prog, ["restore", "--from", file] + there, code=1, given="wrong horse battery\n")
				cli(prog, ["restore", "--from", file] + there, given="correct horse battery\n")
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
			if "no contact" not in cli(prog, ["message-mute", "--to", "nobody"] + at, code=1).stderr:
				raise failed("i: a name nobody has was not refused as such")
			if ask(sock, "add contact carol " + other).startswith("ok"):
				r = cli(prog, ["message-mute", "--to", "carol"] + at, code=1)
				if "2 contacts" not in r.stderr:
					raise failed("i: a shared name was not refused: %r" % r.stderr)
				cli(prog, ["message-mute", "--to", other] + at)
				if cli(prog, ["message-muted"] + at).stdout.split() != ["carol", "key=" + other[:48]]:
					raise failed("i: the one of two named by its key was not the one muted")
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

			# k: A LINE SAID AGAIN (sec 1783), by the id the listing prints.
			cli(prog, ["message-send", "--to", other, "--text", "see you at 8"] + at)
			ids = [ln.split()[0] for ln in cli(prog, ["inbox", "--peer", other, "--ids"] + at).stdout.splitlines()
			       if ln.endswith("see you at 8")]
			if len(ids) != 1 or len(ids[0]) != 32:
				raise failed("k: the line sent was listed with ids %r" % ids)
			cli(prog, ["message-edit", "--to", other, "--id", ids[0]] + at, code=1)
			cli(prog, ["message-edit", "--to", other, "--text", "at 9 then"] + at, code=1)
			cli(prog, ["message-edit", "--to", other, "--id", ids[0], "--text", "at 9 then"] + at)
			if not any(ln.endswith("fzn:edit/%s at 9 then" % ids[0])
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

			r = cli(prog, ["nosuchcommand"] + at, code=1)
			if "usage:" not in r.stderr:
				raise failed("e: an unknown command said %r" % r.stderr[:200])
			r = cli(prog, ["status", "--node-socket", os.path.join(sock_dir, "none")], code=1)
			if not r.stderr.startswith("fuzznet: "):
				raise failed("e: a node not there was said %r" % r.stderr[:200])
			print("livecheck: e: an unknown command a usage, a missing node said as fuzznet's")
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
