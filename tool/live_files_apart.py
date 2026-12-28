#!/usr/bin/env python3
r"""Files the node puts for a request, while it answers others: `make livecheck-faults`, sec 2179.

Each leaf put takes LEAF_US longer (FZN_TUNE_PUT_LEAF_US, which only the faults
build reads), so a file of SIZE put in one call holds a node some WORK_S seconds.
All through, another client asks `get version`, and no answer takes GAP_S.

    a  `add import` of a Keep export whose note has a large film beside it and
       two small pictures: answered once, the note made once, each file whole
    b  a mail of two large attachments imported by its binary op; the message
       comes out byte for byte, and its two are listed with their sizes;
       its folder comes out as a mailbox, a page a mail
    c  `put sticker SPEC`, in text and then as a pack's file in binary: kept,
       one sticker's art written out as it was, the pack nowhere else on the disk
    d  a spec that names a file not there is refused in the spec's words
    e  an import whose client hangs up while its film is put is given up: no
       note, no file, and what was asked after it is answered
    f  an import asked while another client's `put file` runs is put beside it, a
       put beside an import's, and a mail with a small photo comes in at once:
       it was refused as too long

Each leaf read into memory takes as long too: the mail and the art are written
out by a process of their own, others answered all the while.

BOUNDED FROM INSIDE as live_file_loop.py is, whose handling this reuses.

Exit 0 on a pass, 1 on a failure.
"""

import base64
import json
import os
import re
import socket
import struct
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, free_slot  # noqa: E402
from live_trim import failed  # noqa: E402
import live_trim  # noqa: E402
from live_file_loop import ask, hang_up, same, slow_daemon, together, until, watched  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0
SIZE = 3 << 20           # 3072 leaves at 1 ms: over 3 s in one call
WORK_S = 3.0
TOP = "0" * 64
CMD_NOTES, OP_IMPORT, OP_IMPORT_DONE = 8, 159, 160
CMD_STICKERS, OP_PUT, OP_KEPT, OP_ART, OP_DRAWN = 22, 139, 133, 137, 138
CMD_STATUS = 19


def binary(sock, msg):
	"""The messages answered, each a length and its bytes."""
	with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
		s.settimeout(90.0)
		s.connect(sock)
		s.sendall(struct.pack(">H", len(msg)) + msg)
		got = b""
		while True:
			more = s.recv(8192)
			if not more:
				break
			got += more
	rows = []
	while len(got) >= 2:
		n = struct.unpack(">H", got[:2])[0]
		rows.append(got[2:2 + n])
		got = got[2 + n:]
	return rows


def held(sock):
	"""The roots of the files held, and how many."""
	return set(re.findall(r"[0-9a-f]{64}", ask(sock, "list file")))


def notes_under(sock, folder):
	said = ask(sock, "list note " + folder)
	if not said.startswith("ok"):
		raise failed("list note answered %r" % said)
	return said


def folder(sock, name):
	said = ask(sock, "add folder top " + name)
	if not said.startswith("ok "):
		raise failed("add folder answered %r" % said)
	return said.split()[1]


def slow(tag, took):
	if took < WORK_S * 0.9:
		raise failed("%s: done in %.1f s, so nothing slow was tried" % (tag, took))


def keep_export(at, title, second, files):
	os.mkdir(at)
	with open(os.path.join(at, title + ".json"), "w") as f:
		json.dump({"title": title, "textContent": "x", "createdTimestampUsec": 1700000000000000 + second * 1000000,
		           "attachments": [{"filePath": os.path.basename(p)} for p in files]}, f)
	for p, size in files.items():
		with open(os.path.join(at, p), "wb") as f:
			f.write(os.urandom(size))


def main(argv):
	if len(argv) != 2:
		print("usage: live_files_apart.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(43400, 1, 300, 2)
	up = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		r_dir, r = os.path.join(scratch, "r"), os.path.join(sock_dir, "r")
		os.mkdir(r_dir)
		try:
			command(run, ["--fuzznet-dir=" + r_dir, "--new-root"], None)
			up["r"] = slow_daemon(run, "r", r_dir, r, ["--udp-port=%d" % base])

			# a: A NOTE AND ITS FILM.
			keep = os.path.join(scratch, "Keep")
			names = {"film.mp4": SIZE, "one.png": 3000, "two.png": 5000}
			keep_export(keep, "sea", 1, names)
			into = folder(r, "kept")
			with watched("a", r, worked=False) as w:
				said = ask(r, "add import %s %s" % (into, keep))
				slow("a", time.monotonic() - w.began)
			if said != "ok 1 0 0 0 0 0 0 0":
				raise failed("a: `add import` answered %r" % said)
			if "adding" not in w.jobs:
				raise failed("a: the film being put was in no job: %s" % sorted(w.jobs))
			rows = notes_under(r, into).split()[1:]
			note = [w for w in rows if ",sea," in w]
			if len(note) != 1:
				raise failed("a: the folder holds %r" % rows)
			under = notes_under(r, note[0].split(",")[0])
			for name in names:
				if under.count("," + name + ",") != 1:
					raise failed("a: %s is not once under its note: %r" % (name, under))
			if len(held(r)) != 3:
				raise failed("a: three files were brought and %d are held" % len(held(r)))
			again = ask(r, "add import %s %s" % (into, keep))
			if again != "ok 0 1 0 0 0 0 0 0" or len(held(r)) != 3:
				raise failed("a: imported again answered %r, %d files held" % (again, len(held(r))))

			# b: A MAIL OF TWO, by its binary op.
			mail = os.path.join(scratch, "trip.eml")
			with open(mail, "wb") as f:
				f.write(b"From: a@example.org\r\nSubject: Trip\r\nMessage-ID: <trip@example.org>\r\n"
				        b"Content-Type: multipart/mixed; boundary=\"cut\"\r\n\r\n"
				        b"--cut\r\nContent-Type: text/plain\r\n\r\nTwo of them.\r\n")
				for i in range(2):
					body = base64.encodebytes(os.urandom(SIZE // 2)).replace(b"\n", b"\r\n")
					f.write(b"--cut\r\nContent-Type: image/jpeg\r\nContent-Transfer-Encoding: base64\r\n"
					        b"Content-Disposition: attachment; filename=p%d.jpg\r\n\r\n" % i + body)
				f.write(b"--cut--\r\n")
			box = folder(r, "mail")
			path = mail.encode()
			with watched("b", r, worked=False) as w:
				rows = binary(r, bytes((CMD_NOTES, OP_IMPORT)) + bytes.fromhex(box)
				              + struct.pack(">IH", 0, len(path)) + path)
				slow("b", time.monotonic() - w.began)
			if len(rows) != 2 or rows[0][:6] != bytes((CMD_NOTES, OP_IMPORT_DONE, 0, 0, 0, 1)) or rows[1][:2] != bytes((CMD_STATUS, 0)):
				raise failed("b: an import in binary answered %r" % rows)
			note = [w for w in notes_under(r, box).split()[1:] if "Trip" in w]
			out = os.path.join(scratch, "out.eml")
			if len(note) != 1:
				raise failed("b: the folder holds %r" % note)
			with watched("b written out", r, worked=False) as w:
				said = ask(r, "get note %s message %s" % (note[0].split(",")[0], out))
				slow("b written out", time.monotonic() - w.began)
			if not said.startswith("ok") or not same(out, mail):
				raise failed("b: the message written out is not the one imported: %s" % said)
			# ITS TWO PHOTOS MEASURED: a read of each.
			with watched("b listed", r, worked=False) as w:
				said = ask(r, "get note %s parts" % note[0].split(",")[0])
				slow("b listed", time.monotonic() - w.began)
			if said != "ok 2 0 %d,image/jpeg,p0.jpg %d,image/jpeg,p1.jpg" % (SIZE // 2, SIZE // 2):
				raise failed("b: its parts listed as %r" % said)
			# THE FOLDER AS A MAILBOX, a second mail with it: a page to each, how
			# far it is said between them.
			second = os.path.join(scratch, "second.eml")
			with open(mail, "rb") as f, open(second, "wb") as g:
				g.write(f.read().replace(b"<trip@", b"<other@").replace(b"Subject: Trip", b"Subject: Else"))
			said = ask(r, "add import %s %s" % (box, second))
			if said != "ok 1 0 0 0 0 0 0 0":
				raise failed("b: the second mail answered %r" % said)
			boxed = os.path.join(scratch, "mail.mbox")
			for start, left in (("", "1"), ("1 ", "0")):
				with watched("b as a mailbox", r, worked=False) as w:
					said = ask(r, "get note %s mbox %s%s" % (box, start, boxed)).split()
					slow("b as a mailbox", time.monotonic() - w.began)
				if len(said) != 5 or said[:3] != ["ok", "1", "0"] or said[4] != left:
					raise failed("b: a page of the folder answered %r" % said)
				if ("exporting" in ask(r, "rrpc jobs")) != (left == "1"):
					raise failed("b: whether the folder is being written is not said right, %s left" % left)
			with open(boxed, "rb") as f:
				whole = f.read()
			if whole.count(b"\nSubject: ") != 2 or len(whole) < 2 * os.path.getsize(mail):
				raise failed("b: the mailbox of %d bytes is not both mails" % len(whole))
			if len(held(r)) != 7:
				raise failed("b: %d files held where seven were brought" % len(held(r)))

			# c: A PACK, its art most of it.
			art = {"a.png": os.urandom(SIZE), "b.png": os.urandom(5000)}
			for n, b in art.items():
				with open(os.path.join(scratch, n), "wb") as f:
					f.write(b)
			spec = os.path.join(scratch, "pack.spec")
			with open(spec, "w") as f:
				f.write("name large\nsticker 1 static\nmain png 8 8 a.png\nsticker 2 static\nmain png 8 8 b.png\n")
			with watched("c", r, worked=False) as w:
				said = ask(r, "put sticker " + spec)
				slow("c", time.monotonic() - w.began)
			if not re.fullmatch(r"ok [0-9a-f]{64}( host)?", said):
				raise failed("c: `put sticker` answered %r" % said)
			root = said.split()[1]
			for i, n in ((1, "a.png"), (2, "b.png")):
				drawn = os.path.join(scratch, "drawn%d" % i)
				with watched("c drawn", r, worked=False) as w:
					said = ask(r, "get sticker %s %d main %s" % (root, i, drawn))
					if i == 1:
						slow("c drawn", time.monotonic() - w.began)
				if said != "ok 4 8 8" or not same(drawn, os.path.join(scratch, n)):
					raise failed("c: sticker %d answered %r, or is not its art" % (i, said))
			# ITS BINARY OP, whose answer the child sends as rows, and one refused.
			for want in ("drawn", "refused"):
				path = os.path.join(scratch, "drawn3").encode()
				with watched("c drawn in binary", r, worked=False) as w:
					rows = binary(r, bytes((CMD_STICKERS, OP_ART, 0)) + bytes.fromhex(root) + bytes(40) + struct.pack(">Q", 1)
					              + struct.pack(">BH", 3, len(path)) + path)
					slow("c drawn in binary", time.monotonic() - w.began)
				if want == "drawn" and (len(rows) != 2 or rows[0][:2] != bytes((CMD_STICKERS, OP_DRAWN))
				                        or rows[1][:2] != bytes((CMD_STATUS, 0)) or not same(path.decode(), os.path.join(scratch, "a.png"))):
					raise failed("c: a sticker drawn in binary answered %r" % rows)
				if want == "refused" and (len(rows) != 1 or b"the path exists" not in rows[0]):
					raise failed("c: a sticker drawn over a file answered %r" % rows)
			whole = os.path.join(scratch, "whole.pack")
			ref = re.match(r"ok fzn:sticker/([0-9a-f]{64})/([0-9a-f]{64})/(\d+)/1", ask(r, "get sticker %s 1" % root))
			if not ref:
				raise failed("c: a sticker of the pack has no reference")
			said = ask(r, "get file %s%s%016x %s" % (ref.group(1), ref.group(2), int(ref.group(3)), whole))
			if said != "ok":
				raise failed("c: the pack was not written out: %r" % said)
			if ask(r, "remove sticker " + root) != "ok" or ask(r, "remove file " + root) != "ok":
				raise failed("c: the pack was not let go")
			path = whole.encode()
			with watched("c in binary", r, worked=False) as w:
				rows = binary(r, struct.pack(">BBH", CMD_STICKERS, OP_PUT, len(path)) + path)
				slow("c in binary", time.monotonic() - w.began)
			if len(rows) != 2 or rows[0][:34] != bytes((CMD_STICKERS, OP_KEPT)) + bytes.fromhex(root):
				raise failed("c: a pack's file put in binary answered %r" % rows)
			left = [n for n in os.listdir(os.path.join(r_dir, "files")) if n.startswith((".sticker", "mail-part"))]
			if left:
				raise failed("c: working files left: %s" % left)

			# d: REFUSED, as the child found it.
			with open(spec, "w") as f:
				f.write("name none\nsticker 1 static\nmain png 8 8 nowhere.png\n")
			said = ask(r, "put sticker " + spec)
			if said != "error nowhere.png would not read beside the spec":
				raise failed("d: a spec naming a file not there answered %r" % said)

			# e: ITS CLIENT GONE.
			before = held(r)
			late = os.path.join(scratch, "Late")
			keep_export(late, "late", 2, {"first.mp4": 700000, "second.mp4": SIZE})
			gone = folder(r, "gone")
			hang_up(r, "add import %s %s" % (gone, late), 1.6)
			with watched("e", r, worked=False):
				up["r"].wait_for(re.compile(r"waiting for its files given up"), "e's import given up")
				until(lambda: held(r) == before, "e: what was put for nobody let go")
			if ",late," in notes_under(r, gone):
				raise failed("e: a note was made for a client that had gone")

			# f: AFTER ANOTHER'S PUT.
			film = os.path.join(scratch, "film")
			with open(film, "wb") as f:
				f.write(os.urandom(SIZE))
			with watched("f", r, worked=False):
				said = together([lambda: ask(r, "put file " + film),
				                 lambda: (time.sleep(0.5), ask(r, "add import %s %s" % (gone, late)))[1]])
			if not said[0].startswith("ok ") or said[1] != "ok 1 0 0 0 0 0 0 0":
				raise failed("f: a put and an import at once answered %r" % (said,))
			# A SMALL ONE while a film is put, and answered before that is.
			small = os.path.join(scratch, "small.eml")
			with open(small, "wb") as f:
				f.write(b"From: a@example.org\r\nSubject: Small\r\nMessage-ID: <small@example.org>\r\n"
				        b"Content-Type: multipart/mixed; boundary=\"cut\"\r\n\r\n--cut\r\n"
				        b"Content-Type: image/jpeg\r\nContent-Transfer-Encoding: base64\r\n"
				        b"Content-Disposition: attachment; filename=s.jpg\r\n\r\n"
				        + base64.encodebytes(os.urandom(300000)).replace(b"\n", b"\r\n") + b"--cut--\r\n")
			ended = {}

			def timed(name, line):
				said = ask(r, line)
				ended[name] = time.monotonic()
				return said

			said = together([lambda: timed("film", "put file " + film),
			                 lambda: (time.sleep(0.5), timed("mail", "add import %s %s" % (box, small)))[1]])
			if not said[0].startswith("ok ") or said[1] != "ok 1 0 0 0 0 0 0 0":
				raise failed("f: a small mail imported while a film was put answered %r" % (said,))
			if ended["mail"] > ended["film"] - 1.0:
				raise failed("f: a small mail waited for a film to be put")
			# AND THE OTHER WAY, the put asked while the import's film is being put.
			last = os.path.join(scratch, "Last")
			keep_export(last, "last", 3, {"last.mp4": SIZE})
			with watched("f the other way", r, worked=False):
				said = together([lambda: (time.sleep(0.5), ask(r, "put file " + film))[1],
				                 lambda: ask(r, "add import %s %s" % (gone, last))])
			if not said[0].startswith("ok ") or said[1] != "ok 1 0 0 0 0 0 0 0":
				raise failed("f: an import and a put at once answered %r" % (said,))
			print("live_files_apart: a note's film, a mail's parts and a pack put while the node answered")
			return 0
		except failed as e:
			print("live_files_apart: FAILED: %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in up.values():
				d.stop()


if __name__ == "__main__":
	sys.exit(main(sys.argv))
