#!/usr/bin/env python3
"""Two daemons of one identity, one the face: `make livecheck`, sec 666
stage 1.

One store, two fuzznetd processes on it, each with a socket of its own.

    0  a store named and absent is refused; with none named, a store
       command keeps one at the default, $XDG_DATA_HOME/fuzznet (sec 813)

    a  A, started first, takes the claim and is the face: it writes where it
       serves into the store's `face`
    b  B, started second, cannot take it and follows: `status` asked on B's
       socket is answered by A, and a setting written through B is A's
    b2 `get events` asked on B's socket streams A's events, and B answers
       another client while it holds the stream (sec 669)
    b3 thirty clients that close before their answers leave B serving
    b4 A's socket deleted under it and a follower started on its path: it
       says the face's socket is gone, and does not ask itself (sec 1741)
    c  A stopped, B takes the claim within seconds and starts again as the
       face, serving its own socket and called by its own name
    a2 each daemon names the face beside its own socket, `<socket>.face`,
       readable by others; the face's goes with it (sec 1424)
    d  a node with no service, product or extension answers `rrpc` as a
       call and the rest as unsupported, not with its status line (sec 1421)
    e  a node that takes the claim and finds its socket served by another --
       the face changing hands as it starts (fuzzypickles, 2026-12-22) -- starts
       again to follow it, three times at the most, and then ends saying so; also where
       it was started with the environment of one that had done so (20261229T1241Z)
    f  a follower started with TERM blocked, as a start in place leaves one,
       unblocks it, and stops on TERM, its socket removed (sec 2077). Its face was started
       with another's kept listener named, by the number its claim has, and holds the claim

Against a daemon that takes no claim, B boots a second writer on A's store
and phase b's `status` comes from B itself, not A. Against sec 667's
follower, which refused events, phase b2 fails; against one writing to its
clients with write(2), SIGPIPE ends B in phase b3.

BOUNDED FROM INSIDE: one deadline; each daemon in its own process group,
stopped by SIGTERM then SIGKILL, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import signal
import socket
import subprocess
import sys
import tempfile
import time

DEADLINE_S = 120.0


class failed(Exception):
	pass


def ask(sock, line, within=10.0):
	until = time.monotonic() + within
	while True:
		try:
			c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
			c.settimeout(10.0)
			c.connect(sock)
			c.sendall(line.encode() + b"\n")
			reply = b""
			while not reply.endswith(b"\n"):
				got = c.recv(4096)
				if not got:
					break
				reply += got
			c.close()
			return reply.decode(errors="replace").strip()
		except OSError:
			if time.monotonic() > until:
				raise failed("%s never answered %r" % (sock, line))
			time.sleep(0.2)


def copy_of(sock, within=10.0):
	"""The face named beside a daemon's socket, sec 1424, or None."""
	until = time.monotonic() + within
	while True:
		try:
			with open(sock + ".face") as f:
				return f.read().strip()
		except OSError:
			if time.monotonic() > until:
				return None
			time.sleep(0.2)


def face_of(store):
	"""Where the store's face says it serves, or None."""
	try:
		with open(os.path.join(store, "face")) as f:
			return f.read().strip()
	except OSError:
		return None


def main(argv):
	if len(argv) != 2:
		print("usage: live_face.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	fuzznetd = os.path.abspath(argv[1])
	deadline = time.monotonic() + DEADLINE_S
	procs = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzf.", dir="/tmp") as sock_dir:
		store = os.path.join(scratch, "store")
		os.mkdir(store)
		socks = {k: os.path.join(sock_dir, k) for k in ("a", "b")}

		def start(who):
			log = open(os.path.join(scratch, who + ".err"), "w")
			# A LOG DIRECTORY EACH: told none, a daemon logs into the
			# user's own `~/.local/state/fuzznet/log`.
			p = subprocess.Popen([fuzznetd, "--socket=" + socks[who], "--fuzznet-dir=" + store,
			                      "--log-dir=" + os.path.join(scratch, "log-" + who),
			                      "--fuzznet-service=1", "--fuzznet-product=1"],
			                     stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
			procs.append(p)
			return p

		def said(who):
			with open(os.path.join(scratch, who + ".err")) as f:
				return f.read()

		def stop(p):
			if p.poll() is None:
				os.killpg(p.pid, signal.SIGTERM)
				try:
					p.wait(timeout=10)
				except subprocess.TimeoutExpired:
					os.killpg(p.pid, signal.SIGKILL)
					p.wait(timeout=10)

		try:
			# A STORE THAT IS NOT THERE is refused, not made: the claim needs
			# its directory, and a mistyped path must not start an empty store.
			absent = os.path.join(scratch, "absent")
			r = subprocess.run([fuzznetd, "--socket=" + socks["a"], "--fuzznet-dir=" + absent,
			                    "--log-dir=" + os.path.join(scratch, "log-absent"),
			                    "--fuzznet-service=1", "--fuzznet-product=1"],
			                   capture_output=True, timeout=20)
			if r.returncode == 0 or os.path.exists(absent):
				raise failed("0: a store that is not there was started, or made")
			# THE DEFAULT STORE, sec 813: told no --fuzznet-dir, a store
			# command keeps its store in $XDG_DATA_HOME/fuzznet, here HOME's
			# .local/share, made 0700; one others may write to is refused.
			home = os.path.join(scratch, "home")
			os.mkdir(home)
			env = dict(os.environ, HOME=home)
			env.pop("XDG_DATA_HOME", None)
			default = os.path.join(home, ".local", "share", "fuzznet")
			r = subprocess.run([fuzznetd, "--new-root"], capture_output=True, timeout=20,
			                   env=env)
			if r.returncode != 0 or not os.path.isdir(default) \
			   or os.stat(default).st_mode & 0o777 != 0o700 or not os.listdir(default):
				raise failed("0: with no --fuzznet-dir, --new-root kept no store at %s "
				             "(%d): %r" % (default, r.returncode, r.stderr[-300:]))
			os.chmod(default, 0o770)
			r = subprocess.run([fuzznetd, "--new-root"], capture_output=True, timeout=20,
			                   env=env)
			if r.returncode == 0 or b"others may write" not in r.stderr:
				raise failed("0: a default store others may write to was used: %r"
				             % r.stderr[-300:])
			print("livecheck: 0: a missing store named is refused; the default one is made "
			      "0700 and refused once others may write to it")
			# A LINK PLANTED WHERE THE COPY IS MADE, sec 1434: followed, it
			# truncated the file it named; the copy is made new beside it.
			decoy = os.path.join(scratch, "decoy")
			with open(decoy, "w") as f:
				f.write("not yours\n")
			os.symlink(decoy, socks["a"] + ".face.new")
			a = start("a")
			if not ask(socks["a"], "status").startswith("ok "):
				raise failed("a: A's status did not answer ok")
			if copy_of(socks["a"]) != socks["a"]:
				raise failed("a: with a link planted, A wrote no face copy")
			with open(decoy) as f:
				if f.read() != "not yours\n":
					raise failed("a: the face copy was written through a planted link")
			if face_of(store) != socks["a"]:
				raise failed("a: the store's face names %r, not A's socket" % face_of(store))
			# AND BESIDE ITS SOCKET, sec 1424, for a client who cannot read
			# the store.
			if copy_of(socks["a"]) != socks["a"]:
				raise failed("a: A's socket's face copy names %r" % copy_of(socks["a"]))
			if os.stat(socks["a"] + ".face").st_mode & 0o044 != 0o044:
				raise failed("a: the face copy is not readable by others")
			print("livecheck: a: A took the claim and is the face, its socket in the store")

			b = start("b")
			until = time.monotonic() + 20.0
			while "following the face" not in said("b"):
				if b.poll() is not None or time.monotonic() > until:
					raise failed("b: B did not follow; it said %r" % said("b")[-300:])
				time.sleep(0.2)
			a_status = ask(socks["a"], "status")
			b_status = ask(socks["b"], "status")
			if a_status.split()[:3] != b_status.split()[:3]:
				raise failed("b: B's status %r is not A's %r" % (b_status[:60], a_status[:60]))
			if ask(socks["b"], "set setting host x/through 1") != "ok":
				raise failed("b: a setting written through B was refused")
			if ask(socks["a"], "get setting host x/through").split()[:1] != ["ok"]:
				raise failed("b: A does not hold the setting written through B")
			# B SAYS WHERE THE FACE IS beside its own socket, sec 1424: A's.
			if copy_of(socks["b"]) != socks["a"]:
				raise failed("b: B's socket's face copy names %r, not A's" % copy_of(socks["b"]))
			print("livecheck: b: B followed, its status and a setting written through it A's")

			# EVENTS THROUGH B, with a request beside them: the follower holds
			# the subscriber's connection open to the face and passes each
			# event as it comes, while it answers another client.
			sub = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
			sub.settimeout(10.0)
			sub.connect(socks["b"])
			sub.sendall(b"get events\n")
			held = b""

			def sub_line():
				nonlocal held
				until = time.monotonic() + 10.0
				while b"\n" not in held:
					if time.monotonic() > until:
						raise failed("b2: no line on B's events within 10 s (held %r)" % held)
					got = sub.recv(4096)
					if not got:
						raise failed("b2: B's events closed (held %r)" % held)
					held += got
				line, held = held.split(b"\n", 1)
				return line.decode(errors="replace")

			first = sub_line()
			if first != "ok events":
				raise failed("b2: `get events` through B answered %r" % first)
			if not ask(socks["b"], "status").startswith("ok "):
				raise failed("b2: B did not answer status while holding events open")
			if ask(socks["a"], "set setting host x/evented 1") != "ok":
				raise failed("b2: a setting written through A was refused")
			ev = sub_line()
			if ev != "event setting -":
				raise failed("b2: B passed %r, not the setting's event" % ev)
			sub.close()
			print("livecheck: b2: events streamed through B, and B answered beside them")

			# CLIENTS THAT LEAVE BEFORE THEIR ANSWER: the follower's write to
			# each is to a closed socket, which must not stop it.
			for _ in range(30):
				c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
				try:
					c.connect(socks["b"])
					c.sendall(b"status\n")
				except OSError as e:
					raise failed("b3: B stopped taking clients (%s); it exited %r"
					             % (e, b.poll()))
				finally:
					c.close()
			time.sleep(1.0)
			if b.poll() is not None:
				raise failed("b3: B exited %r after clients left early" % b.returncode)
			if not ask(socks["b"], "status").startswith("ok "):
				raise failed("b3: B did not answer after clients left early")
			print("livecheck: b3: thirty clients left before their answers, and B served on")

			# THE FACE'S SOCKET DELETED UNDER IT, sec 1741, and a follower
			# started on the same path: what it passed to the face came back
			# to itself until it had no descriptor left.
			os.unlink(socks["a"])
			socks["c"] = socks["a"]
			c_proc = start("c")
			until = time.monotonic() + 20.0
			while "following the face" not in said("c"):
				if c_proc.poll() is not None or time.monotonic() > until:
					raise failed("b4: C did not follow; it said %r" % said("c")[-300:])
				time.sleep(0.2)
			for _ in range(3):
				got = ask(socks["c"], "status")
				if not got.startswith("error the face's socket is gone"):
					raise failed("b4: a follower on the face's own path answered %r" % got)
			held = len(os.listdir("/proc/%d/fd" % c_proc.pid))
			if held > 60:
				raise failed("b4: a follower on the face's own path holds %d descriptors" % held)
			stop(c_proc)
			print("livecheck: b4: a follower on the face's own path says so, holding %d "
			      "descriptors" % held)

			pid_b = b.pid
			stop(a)
			until = time.monotonic() + 30.0
			while "starting again as the face" not in said("b"):
				if b.poll() is not None or time.monotonic() > until:
					raise failed("c: B did not take the face; it said %r" % said("b")[-300:])
				time.sleep(0.2)
			if not ask(socks["b"], "status", within=30.0).startswith("ok "):
				raise failed("c: B, now the face, did not answer")
			if face_of(store) != socks["b"]:
				raise failed("c: the store's face names %r, not B's socket" % face_of(store))
			if b.pid != pid_b or b.poll() is not None:
				raise failed("c: B did not start again in place")
			# ITS OWN NAME, though it was run anew as /proc/self/exe.
			with open("/proc/%d/comm" % b.pid) as f:
				name = f.read().strip()
			if name != os.path.basename(b.args[0])[:15]:
				raise failed("c: B, started again in place, is called %r" % name)
			# A'S COPY GONE WITH A, and B's naming B now, sec 1424.
			if os.path.exists(socks["a"] + ".face"):
				raise failed("c: A stopped and left its face copy")
			if copy_of(socks["b"]) != socks["b"]:
				raise failed("c: B, now the face, has a copy naming %r" % copy_of(socks["b"]))
			print("livecheck: c: A gone, B took the claim and serves as the face")

			# d: NO CAPABILITY AND NO EXTENSION, sec 1421: a fuzznetd started
			# with neither --fuzznet-service nor --fuzznet-product answered
			# every verb with its status line, an `ok` a client read as a
			# procedure's answer. `rrpc` is answered as a call is, the rest
			# is unsupported, and `status` stays the status line.
			stop(b)
			alone_store = os.path.join(scratch, "store-alone")
			os.mkdir(alone_store)
			alone_sock = os.path.join(sock_dir, "n")
			n_log = open(os.path.join(scratch, "n.err"), "w")
			n_proc = subprocess.Popen([fuzznetd, "--socket=" + alone_sock, "--fuzznet-dir=" + alone_store,
			                           "--log-dir=" + os.path.join(scratch, "log-n")],
			                          stdout=n_log, stderr=subprocess.STDOUT, start_new_session=True)
			procs.append(n_proc)
			if not ask(alone_sock, "status", within=30.0).startswith("ok "):
				raise failed("d: a node with no capability did not answer status")
			got = ask(alone_sock, "rrpc nosuch")
			if got != "error no procedure nosuch here":
				raise failed("d: with no capability, rrpc nosuch answered %r" % got)
			got = ask(alone_sock, "list contact")
			if not got.startswith("unsupported"):
				raise failed("d: with no capability, list contact answered %r" % got)
			stop(n_proc)
			print("livecheck: d: with no capability and no extension, rrpc answered as a call, "
			      "the rest unsupported")

			# f: A FOLLOWER STARTED WITH TERM BLOCKED, as a start in place leaves it (sec 2077):
			# vscp's follower, started again as the face and following once more, polled on with
			# TERM pending and never stopped. It takes TERM again, and stops on it.
			f_store = os.path.join(scratch, "store-f")
			os.mkdir(f_store)
			socks["fa"] = os.path.join(sock_dir, "fa")
			socks["fb"] = os.path.join(sock_dir, "fb")

			def start_in(who, store_here, preexec=None, env=None):
				log = open(os.path.join(scratch, who + ".err"), "w")
				p = subprocess.Popen([fuzznetd, "--socket=" + socks[who], "--fuzznet-dir=" + store_here,
				                      "--log-dir=" + os.path.join(scratch, "log-" + who),
				                      "--fuzznet-service=1", "--fuzznet-product=1"],
				                     stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
				                     preexec_fn=preexec, env=dict(os.environ, **(env or {})))
				procs.append(p)
				return p

			fa = start_in("fa", f_store)
			if not ask(socks["fa"], "status", within=30.0).startswith("ok "):
				raise failed("f: the face did not answer")
			claims = []
			for n in os.listdir("/proc/%d/fd" % fa.pid):
				try:
					if os.readlink("/proc/%d/fd/%s" % (fa.pid, n)) == os.path.join(os.path.realpath(f_store), "claim"):
						claims.append(n)
				except FileNotFoundError:
					pass # one it opened for a moment
			if len(claims) != 1:
				raise failed("f: the face holds its claim by %r" % claims)
			stop(fa)
			fa = start_in("fa", f_store, env={"FZND_LISTEN_FD": "1:" + claims[0]})
			if not ask(socks["fa"], "status", within=30.0).startswith("ok "):
				raise failed("f: the face did not answer, started with another's listener named")
			fb = start_in("fb", f_store, preexec=lambda: signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM}))
			until = time.monotonic() + 20.0
			while "following the face" not in said("fb"):
				if fb.poll() is not None or time.monotonic() > until:
					raise failed("f: the follower did not follow; it said %r" % said("fb")[-300:])
				time.sleep(0.2)
			if not ask(socks["fb"], "status").startswith("ok "):
				raise failed("f: the follower did not answer")
			blocked = None
			with open("/proc/%d/status" % fb.pid) as f:
				for line in f:
					if line.startswith("SigBlk:"):
						blocked = int(line.split()[1], 16)
			if blocked is None or blocked & (1 << (signal.SIGTERM - 1)):
				raise failed("f: the follower still blocks TERM (SigBlk %r)"
				             % (None if blocked is None else "%x" % blocked))
			os.kill(fb.pid, signal.SIGTERM)
			try:
				fb.wait(timeout=10.0)
			except subprocess.TimeoutExpired:
				raise failed("f: a follower started with TERM blocked did not stop on TERM in 10 s")
			if fb.returncode != 0:
				raise failed("f: the follower stopped on TERM with %r, not 0" % fb.returncode)
			if os.path.exists(socks["fb"]):
				raise failed("f: the follower stopped on TERM and left its socket")
			stop(fa)
			print("livecheck: f: a follower started with TERM blocked takes it again, and stops on it")

			# e: ITS SOCKET ANOTHER'S AS IT STARTS AS THE FACE. A plain listener stands for the face
			# that took it meanwhile, holding no claim, so each start again finds the same.
			import socket as socketmod
			import threading
			held_sock = os.path.join(sock_dir, "h")
			held = socketmod.socket(socketmod.AF_UNIX, socketmod.SOCK_STREAM)
			held.bind(held_sock)
			held.listen(16)
			held.settimeout(0.5)
			ended = []

			# ANSWERING AS A FACE DOES, by taking each connection: one that took none would block
			# whoever asks once its backlog filled.
			def takes():
				while not ended:
					try:
						c, _ = held.accept()
						c.close()
					except OSError:
						pass

			threading.Thread(target=takes, daemon=True).start()
			try:
				race_store = os.path.join(scratch, "store-race")
				os.mkdir(race_store)
				race_log = os.path.join(scratch, "race.err")
				with open(race_log, "w") as r_log:
					r_proc = subprocess.Popen([fuzznetd, "--socket=" + held_sock, "--fuzznet-dir=" + race_store,
					                           "--log-dir=" + os.path.join(scratch, "log-race")],
					                          stdout=r_log, stderr=subprocess.STDOUT, start_new_session=True,
					                          env=dict(os.environ, FZND_FACE_AGAIN="1:3"))
					procs.append(r_proc)
					try:
						rc = r_proc.wait(timeout=60.0)
					except subprocess.TimeoutExpired:
						raise failed("e: a node finding its socket another's never ended")
				# WHAT IT SAID, on stderr and in its log.
				said_here = ""
				for path in [race_log] + [os.path.join(top, n) for top, _, names in os.walk(os.path.join(scratch, "log-race"))
				                          for n in names]:
					with open(path, errors="replace") as f:
						said_here += f.read()
				tries = sum(("starting again to follow it (%d of 3)" % n) in said_here for n in range(1, 5))
				if rc == 0 or tries != 3 or "could not listen" not in said_here:
					raise failed("e: ended %r after %d start(s) again: %r" % (rc, tries, said_here[-400:]))
			finally:
				ended.append(1)
				held.close()
			print("livecheck: e: its socket served by another as it became the face, it started again to "
			      "follow three times, and ended")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			for p in procs:
				stop(p)
		if time.monotonic() > deadline:
			print("livecheck: FAILED -- past the deadline")
			return 1
	print("livecheck: two daemons of one identity, one the face, and a follower took over")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
