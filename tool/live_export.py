#!/usr/bin/env python3
"""A conversation written out to a file, by a running host: sec 1991.

One store, a contact with no address, its lines written straight in:

    a  `fuzznet message-export --to sam --out PATH` (the client's
       fzn_rpc_message_export, request 0a 95) writes the conversation as
       text, oldest line first: when and who for each line, this user's own
       as "me", a reply by the line it answers, a reaction by the line it
       names, a file by its name and size, a second line of the words under
       the first and an escape harmless; it says how many lines; the file is
       this user's alone
    b  the same again: refused before anything is asked, the file kept; and
       a relative --out written where the command was run
    c  the text verb `get message sam export PATH` writes the same bytes, and
       answers `ok LINES BYTES`

BOUNDED FROM INSIDE as live_owed.py is, whose daemon handling this reuses:
one deadline, the daemon in its own process group and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect  # noqa: E402
from live_trim import ask, failed, left  # noqa: E402

# A PREKEY'S TEXT: version and object, a byte each, then the host's key.
PREKEY_HOST = slice(4, 68)
ROOT = "ab" * 32
KEY = "cd" * 32

LINES = [
	"add message sam in %s at 1700000000000 hello%%0aworld" % ("01" * 16),
	"add message sam out %s at 1700000060000 fzn:reply/%s%%20hi" % ("02" * 16, "01" * 16),
	"add message sam in %s at 1700000120000 fzn:react/%s%%20ok" % ("03" * 16, "02" * 16),
	"add message sam in %s at 1700000180000 fzn:file/%s/%s/4096%%20holiday%%20photo.jpg" % ("04" * 16, ROOT, KEY),
	"add message sam in %s at 1700000240000 a%%20%%1b[2J%%20trick" % ("05" * 16),
]

WANT = ("Conversation with sam, 5 lines, oldest first.\n"
        "\n"
        "2023-11-14 22:13 +0000 sam: hello\n"
        "    world\n"
        "2023-11-14 22:14 +0000 me: (in reply to sam's line of 2023-11-14 22:13 +0000) hi\n"
        "2023-11-14 22:15 +0000 sam: (reacted ok to my line of 2023-11-14 22:14 +0000)\n"
        "2023-11-14 22:16 +0000 sam: [file] holiday photo.jpg, 4096 bytes\n"
        "2023-11-14 22:17 +0000 sam: a ?[2J trick\n")


def export(cli, sock_path, what, out, cwd=None):
	r = subprocess.run([cli, "message-export", "--to", "sam", "--out", out, "--node-socket", sock_path],
	                   capture_output=True, timeout=min(60.0, left()), cwd=cwd)
	return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")


def read(path):
	with open(path, encoding="utf-8") as f:
		return f.read()


def main(argv):
	if len(argv) != 3:
		print("usage: live_export.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	cli = os.path.abspath(argv[2])
	run.started = []
	# THE HOST'S ZONE, which the times are written in.
	os.environ["TZ"] = "UTC"
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "a")
		other = os.path.join(scratch, "sam")
		sock = os.path.join(sock_dir, "a")
		out = os.path.join(scratch, "sam.txt")
		os.mkdir(store)
		os.mkdir(other)
		try:
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			command(run, ["--fuzznet-dir=" + other, "--new-root"], None)
			sam = command(run, ["--fuzznet-dir=" + other, "--prekey"], None)[PREKEY_HOST]
			d = daemon(run, "a1", store, sock)
			try:
				expect(sock, "a", "add contact sam " + sam, "ok")
				for line in LINES:
					expect(sock, "a", line, "ok")

				# a: written out by the command, in binary.
				rc, said, err = export(cli, sock, "a", out)
				if rc != 0 or not said.startswith("5 line(s), %d bytes, written to %s" % (len(WANT), out)):
					raise failed("a: message-export answered %d: %s%s" % (rc, said[-300:], err[-300:]))
				if not os.path.exists(out) or read(out) != WANT:
					raise failed("a: the file written was %r" % (read(out) if os.path.exists(out) else None))
				if stat.S_IMODE(os.stat(out).st_mode) != 0o600:
					raise failed("a: the file was written %o, not this user's alone" % os.stat(out).st_mode)
				print("livecheck: a: the conversation was written out, 5 lines, %d bytes" % len(WANT))

				# b: not over a file; a relative path where the command ran.
				with open(out, "a", encoding="utf-8") as f:
					f.write("kept\n")
				rc, said, err = export(cli, sock, "b", out)
				if rc == 0 or "there already" not in err or not read(out).endswith("kept\n"):
					raise failed("b: message-export over a file answered %d: %s%s" % (rc, said, err))
				rc, said, err = export(cli, sock, "b", "here.txt", cwd=scratch)
				if rc != 0 or read(os.path.join(scratch, "here.txt")) != WANT:
					raise failed("b: a relative --out answered %d: %s%s" % (rc, said, err))
				print("livecheck: b: a file there kept, a relative path written where the command ran")

				# c: the text verb, the same bytes.
				verb_out = os.path.join(scratch, "verb.txt")
				reply = ask(sock, "get message sam export " + verb_out)
				if reply != "ok 5 %d" % len(WANT) or read(verb_out) != WANT:
					raise failed("c: the verb answered %r" % reply)
				print("livecheck: c: the text verb wrote the same bytes")
			finally:
				d.stop()
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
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
	print("livecheck: a conversation was written out by every way a client asks")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
