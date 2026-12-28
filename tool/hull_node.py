#!/usr/bin/env python3
"""One machine's part in a NAT test on hull: sec 692's end-to-end test.

    hull_node.py ROLE VOLUME FUZZNETD [NAME=VALUE ...]

Run INSIDE a hull guest, as its command, by `tool/hull_nat.py`. The guest is
root of its own kernel, so it sets its own addresses and NAT. VOLUME is a
directory shared with the host and every other machine of the test: the
machines hand each other their prekeys and cards as files in it, and each
writes what it saw to VOLUME/ROLE.json for the host to judge.

ROLES:
- gateway: eth1 on its home segment as HOME_ADDR, eth2 on the public one as
  PUBLIC_ADDR, forwarding, and nftables masquerading the home side out of
  the public one -- a home router.
- root: eth1 on the public segment at ADDR, an estate's root serving on
  PORT. It pairs the member whose prekey appears, sets an estate setting,
  and waits for the member's own host setting to reach it, through the NAT,
  by the member's push.
- member: eth1 on its home segment at ADDR, routed through GATEWAY. It
  writes its prekey, joins with the card it is given, pulls from the root
  at ROOT_ADDR, and waits for the root's setting to reach it.

BOUNDED FROM INSIDE: every wait has DEADLINE seconds in all, 300 by
default; fuzznetd is stopped before the role ends; and the role ends when
VOLUME/stop appears or the deadline passes, whichever is first.
"""

import json
import re
import os
import socket
import subprocess
import sys
import time

CAPABILITY = ["--fuzznet-service=1", "--fuzznet-product=1"]


class failed(Exception):
	pass


def run(*argv):
	r = subprocess.run(list(argv), capture_output=True, timeout=30)
	if r.returncode != 0:
		raise failed("%s answered %d: %s" % (" ".join(argv), r.returncode,
		                                      r.stderr.decode(errors="replace")[:300]))
	return r.stdout.decode(errors="replace").strip()


def ask(sock, line):
	s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	s.settimeout(20.0)
	try:
		s.connect(sock)
		s.sendall(line.encode() + b"\n")
		buf = b""
		while b"\n" not in buf:
			chunk = s.recv(4096)
			if not chunk:
				break
			buf += chunk
	finally:
		s.close()
	return buf.decode(errors="replace").strip()


class role:
	def __init__(self, name, volume, fuzznetd, opts):
		self.name = name
		self.volume = volume
		self.fuzznetd = fuzznetd
		self.opts = opts
		self.until = time.monotonic() + float(opts.get("DEADLINE", "300"))
		self.seen = {"role": name}
		self.proc = None

	def left(self):
		return self.until - time.monotonic()

	def wait_file(self, name):
		path = os.path.join(self.volume, name)
		while not os.path.exists(path):
			if self.left() <= 0:
				raise failed("%s never appeared" % name)
			if os.path.exists(os.path.join(self.volume, "stop")):
				raise failed("stopped waiting for %s" % name)
			time.sleep(0.2)
		with open(path) as f:
			return f.read().strip()

	def put_file(self, name, text):
		tmp = os.path.join(self.volume, "." + name + ".tmp")
		with open(tmp, "w") as f:
			f.write(text + "\n")
		os.rename(tmp, os.path.join(self.volume, name))

	def wait_reply(self, sock, line, good, what):
		reply = ""
		while self.left() > 0:
			try:
				reply = ask(sock, line)
			except OSError:
				reply = ""
			if good(reply):
				return reply
			time.sleep(0.5)
		raise failed("%s: %r last answered %r" % (what, line, reply))

	def daemon(self, store, sock, extra):
		log = open("/tmp/fuzznetd.%s.err" % self.name, "w")
		self.log_dir = "/tmp/log-" + self.name
		self.proc = subprocess.Popen(
			[self.fuzznetd, "--socket=" + sock, "--fuzznet-dir=" + store,
			 "--log-dir=/tmp/log-" + self.name, "--log-level=debug"] + CAPABILITY + extra,
			stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
		self.wait_reply(sock, "status", lambda r: r.startswith("ok "), "the daemon's start")

	def address(self, nic, addr, gateway=None):
		run("ip", "link", "set", nic, "up")
		run("ip", "addr", "add", addr, "dev", nic)
		if gateway:
			# REPLACING passt's default through eth0, so the home machine reaches
			# out only through its gateway.
			run("ip", "route", "replace", "default", "via", gateway, "dev", nic)

	def finish(self, ok, why=""):
		self.seen["ok"] = ok
		if why:
			self.seen["why"] = why
		self.put_file(self.opts.get("NAME", self.name) + ".json",
		              json.dumps(self.seen, sort_keys=True))
		# HELD UP until the host says stop, so every machine is up while any
		# still waits on it.
		# A GATEWAY'S UDP MAPPINGS, sampled while it waits, at most 500 kept:
		# what its NAT made of a hole punched through it (sec 698).
		mappings, tick = [], 0
		while self.left() > 0 and not os.path.exists(os.path.join(self.volume, "stop")):
			if self.name == "gateway" and tick % 4 == 0 and len(mappings) < 500:
				try:
					with open("/proc/net/nf_conntrack") as f:
						for line in f:
							entry = " ".join(w for w in line.split() if "=" in w)
							if " udp " in line and entry not in mappings:
								mappings.append(entry)
				except OSError as e:
					mappings = mappings or ["no conntrack table: %s" % e]
			tick += 1
			time.sleep(0.5)
		if mappings:
			self.put_file(self.opts.get("NAME", self.name) + ".conntrack",
			              "\n".join(mappings[:500]))
		if self.proc and self.proc.poll() is None:
			self.proc.terminate()
			try:
				self.proc.wait(timeout=10)
			except subprocess.TimeoutExpired:
				self.proc.kill()
		# THE DAEMON'S LOG KEPT, at most a MiB of its end, for the host to
		# read why a step failed: the guest's /tmp goes with the machine.
		log = os.path.join(getattr(self, "log_dir", "/nonexistent"), "fuzznetd.log")
		if os.path.exists(log):
			with open(log, "rb") as f:
				f.seek(max(0, os.path.getsize(log) - (1 << 20)))
				tail = f.read()
			with open(os.path.join(self.volume, self.opts.get("NAME", self.name) + ".log"),
			          "wb") as f:
				f.write(tail)


def gateway(r):
	r.address("eth1", r.opts["HOME_ADDR"])
	r.address("eth2", r.opts["PUBLIC_ADDR"])
	# THE NAT BEFORE THE FORWARDING: forwarding first let a datagram that
	# came in the gap through unmasqueraded, and the root saw the member's
	# home address -- one run in three, until this order.
	# AND A HOME ROUTER'S WAN SIDE, dropping what it did not ask for, sec
	# 698: without it the gateway's own stack took an unasked datagram --
	# the first half of a hole punch -- and answered it port unreachable,
	# which confirmed a conntrack entry for it, and the masquerade then gave
	# the other half another port. Dropped here, the entry is never
	# confirmed. 3 of 5 introductions failed so, on one gateway or the other.
	# SYMMETRIC=1, sec 1045: a port of its own for each destination, so no
	# introduction can punch a hole through it and only a relay reaches behind.
	random = " random" if r.opts.get("SYMMETRIC") == "1" else ""
	rules = ("table ip nat {\n"
	         " chain post { type nat hook postrouting priority 100; oifname \"eth2\" masquerade%s; }\n"
	         % random +
	         "}\n"
	         "table ip filter {\n"
	         " chain wan { type filter hook input priority 0; iifname \"eth2\" ct state new drop; }\n"
	         "}\n")
	with open("/tmp/nat.nft", "w") as f:
		f.write(rules)
	run("/usr/sbin/nft", "-f", "/tmp/nat.nft")
	r.seen["nat"] = run("/usr/sbin/nft", "list", "ruleset").count("masquerade")
	with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
		f.write("1\n")
	r.put_file(r.opts.get("READY", "gateway.ready"), "1")


def root(r):
	r.address("eth1", r.opts["ADDR"])
	store, sock, port = "/tmp/store", "/tmp/fzn.sock", r.opts["PORT"]
	os.mkdir(store)
	run(r.fuzznetd, "--fuzznet-dir=" + store, "--new-root", *CAPABILITY)
	prekey = r.wait_file("prekey.member")
	card = run(r.fuzznetd, "--fuzznet-dir=" + store, "--pair=" + prekey, "--delegable",
	           *CAPABILITY).splitlines()[-1]
	r.put_file("card.member", card)
	r.daemon(store, sock, ["--udp-port=" + port])
	host = r.opts["ADDR"].split("/")[0]
	if ask(sock, "set setting host net/address %s %s" % (host, port)) != "ok" \
	   or ask(sock, "set setting estate nat/from-root 1") != "ok":
		raise failed("the root's settings were refused")
	member = r.wait_file("key.member")
	r.wait_reply(sock, "get setting host=%s nat/from-member" % member,
	             lambda x: x.endswith(" 1"), "the member's setting at the root")
	# WHERE THE MEMBER CAME FROM, as the root's meter counted it: the
	# gateway's public address, if it crossed a NAT.
	rows = ask(sock, "list transfer").split()[3:]
	r.seen["peers"] = sorted({row.split(",")[1].rsplit(":", 1)[0] for row in rows})
	# EACH ROW, family, peer and bytes each way: a peer counted only going
	# out is one asked that never answered.
	r.seen["rows"] = [",".join(row.split(",")[i] for i in (0, 1, 3, 4)) for row in rows]
	for k in ("net/address", "routing/advertise"):
		r.seen[k + "@member"] = ask(sock, "get setting host=%s %s" % (member, k))


def member(r):
	r.address("eth1", r.opts["ADDR"], r.opts["GATEWAY"])
	store, sock = "/tmp/store", "/tmp/fzn.sock"
	os.mkdir(store)
	prekey = run(r.fuzznetd, "--fuzznet-dir=" + store, "--prekey", *CAPABILITY).splitlines()[-1]
	r.put_file("prekey.member", prekey)
	card = r.wait_file("card.member")
	# NOTHING SENT before the gateway masquerades.
	r.wait_file("gateway.ready")
	run(r.fuzznetd, "--fuzznet-dir=" + store, "--accept=" + card, "--join", *CAPABILITY)
	root_host, root_port = r.opts["ROOT_ADDR"].split(":")
	r.daemon(store, sock, ["--root-at", root_host, root_port])
	key = ask(sock, "get identity").split()
	if len(key) < 2 or key[0] != "ok":
		raise failed("get identity answered %r" % key)
	r.put_file("key.member", key[1])
	r.wait_reply(sock, "get setting estate nat/from-root", lambda x: x.endswith(" 1"),
	             "the root's setting at the member")
	if ask(sock, "set setting host nat/from-member 1") != "ok":
		raise failed("the member's own setting was refused")
	r.seen["took_root_setting"] = True


def node(r):
	"""A PLAN'S STEPS, from VOLUME/plan.NAME.json, NAME this machine's: what
	`tool/hull_estates.py` asks of each machine of a topology. Each step
	is a dict:

	    {"cli": [ARG...], "put": FILE, "var": V}   fuzznetd ARG... on the
	                                                store, its last line kept
	    {"wait": FILE, "var": V}                     a file another machine
	                                                writes, read into V
	    {"daemon": [ARG...], "env": {K: V}}          fuzznetd started, serving
	    {"ask": LINE, "expect": PREFIX, "word": N,   a verb; its reply's word N
	     "put": FILE, "var": V}                      kept
	    {"until": LINE, "contains": S | "endswith": S | "matches": REGEX,
	     "within": SECONDS}                         asked again until it says so

	`{V}` in a string is a variable. Every step may carry a "label", under
	which its outcome and the seconds since the plan began are recorded; a
	step with "soft": true records a failure and the plan goes on, so one
	run maps every journey rather than stopping at the first that fails."""
	r.address("eth1", r.opts["ADDR"], r.opts.get("GATEWAY"))
	store, sock = "/tmp/store", "/tmp/fzn.sock"
	os.mkdir(store)
	with open(os.path.join(r.volume, "plan.%s.json" % r.opts["NAME"])) as f:
		plan = json.load(f)
	var = {}
	began = time.monotonic()
	r.seen["steps"] = []

	def sub(x):
		return x.format(**var) if isinstance(x, str) else [sub(y) for y in x]

	for step in plan:
		label = step.get("label")
		t0 = time.monotonic()
		out = ""
		try:
			if "cli" in step:
				out = run(r.fuzznetd, "--fuzznet-dir=" + store, *(sub(step["cli"]) + CAPABILITY))
				out = out.splitlines()[-1] if out else ""
			elif "wait" in step:
				out = r.wait_file(sub(step["wait"]))
			elif "daemon" in step:
				os.environ.update(step.get("env", {}))
				r.daemon(store, sock, sub(step["daemon"]))
			elif "ask" in step:
				out = ask(sock, sub(step["ask"]))
				if "expect" in step and not out.startswith(sub(step["expect"])):
					raise failed("%r answered %r" % (sub(step["ask"]), out))
			elif "until" in step:
				until = time.monotonic() + float(step.get("within", r.left()))
				while True:
					try:
						out = ask(sock, sub(step["until"]))
					except OSError:
						out = ""
					if ("contains" in step and sub(step["contains"]) in out) \
					   or ("endswith" in step and out.endswith(sub(step["endswith"]))) \
					   or ("matches" in step and re.search(step["matches"], out)):
						break
					if time.monotonic() > until or r.left() <= 0:
						raise failed("%r last answered %r" % (sub(step["until"]), out))
					time.sleep(1.0)
			if "word" in step:
				out = out.split()[step["word"]]
			if "var" in step:
				var[step["var"]] = out
			if "put" in step:
				r.put_file(sub(step["put"]), out)
			if label:
				r.seen["steps"].append({"label": label, "ok": True,
				                        "at": round(time.monotonic() - began, 1),
				                        "took": round(time.monotonic() - t0, 1)})
				# AN ANSWER KEPT WHOLE, where what was said is the finding.
				if step.get("keep"):
					r.seen["steps"][-1]["said"] = out[:400]
		except (failed, OSError, subprocess.TimeoutExpired, IndexError, KeyError) as e:
			r.seen["steps"].append({"label": label or str(step)[:60], "ok": False,
			                        "at": round(time.monotonic() - began, 1), "why": str(e)[:300]})
			if not step.get("soft"):
				raise failed("step %s: %s" % (label or step, e))


def holder(r):
	"""HOSTUP'S HOLDING SIDE, sec 1815, for `tool/hull_hostup.py`: the estate's
	root, which pairs the target, sees it switch itself off when nothing holds
	it, wakes it by Wake-on-LAN by holding it, and then holds it from a time
	ahead, which the target's own clock must wake it for."""
	for k, v in r.opts.items():
		if k.startswith("FZN_TUNE_"):
			os.environ[k] = v
	r.address("eth1", r.opts["ADDR"])
	store, sock, port = "/tmp/store", "/tmp/fzn.sock", r.opts["PORT"]
	os.mkdir(store)
	run(r.fuzznetd, "--fuzznet-dir=" + store, "--new-root", *CAPABILITY)
	prekey = r.wait_file("prekey.target")
	card = run(r.fuzznetd, "--fuzznet-dir=" + store, "--pair=" + prekey, "--delegable",
	           *CAPABILITY).splitlines()[-1]
	r.put_file("card.target", card)
	r.daemon(store, sock, ["--udp-port=" + port])
	if ask(sock, "set setting host net/address %s %s" % (r.opts["ADDR"].split("/")[0], port)) != "ok":
		raise failed("the holder's address was refused")
	target = r.wait_file("key.target")[:16]
	began = time.monotonic()

	def heard(s):
		"""Seconds since the target's machine was heard; None never."""
		# `ok held UNTIL COUNT HEARD` or `ok idle NEXT HEARD`: the last word,
		# `-` for never.
		w = ask(sock, "get hostup %s" % target).split()
		return int(w[-1]) if len(w) >= 4 and w[0] == "ok" and w[-1].isdigit() else None

	# 1: started by hand, as a person switches a machine on, it stays on
	# (sec 1827); turned off, with nothing holding it, it goes at once.
	r.wait_reply(sock, "get setting host=%s host/wake" % r.wait_file("key.target"),
	             lambda x: x.startswith("ok host lan"), "the target's host/wake")
	time.sleep(90.0)
	if os.path.exists(os.path.join(r.volume, "off.1")):
		raise failed("the target, switched on by hand, switched itself off when idle")
	asked = time.monotonic()
	if not ask(sock, "set hostup %s off" % target).startswith("ok"):
		raise failed("turning the target off was refused")
	while r.left() > 0 and not ((heard(0) or 0) > 30 and os.path.exists(os.path.join(r.volume, "off.1"))):
		time.sleep(1.0)
	r.seen["off_asked_s"] = round(time.monotonic() - asked)
	if not os.path.exists(os.path.join(r.volume, "off.1")):
		raise failed("the target never switched itself off")
	# 2: held, silent: woken by a magic packet.
	t0 = time.monotonic()
	if ask(sock, "add hostup %s job 600" % target) != "ok":
		raise failed("the hold was refused")
	r.wait_file("boot.2")
	r.wait_reply(sock, "get hostup %s" % target, lambda x: heard(0) is not None and heard(0) < 15,
	             "the target heard again after its wake")
	r.seen["woke_lan_s"] = round(time.monotonic() - t0)
	# 3: let go, and held from four minutes ahead; the target says no more how
	# it is woken, so only its own clock can bring it up for the hold.
	r.put_file("phase.3", "1")
	r.wait_file("nowake")
	r.wait_reply(sock, "get setting host=%s host/wake" % r.wait_file("key.target"),
	             lambda x: x.startswith("ok absent"), "the target's host/wake gone")
	if ask(sock, "remove hostup %s job" % target) != "ok":
		raise failed("letting go was refused")
	start = int(time.time()) + int(r.opts.get("AHEAD", "240"))
	if ask(sock, "add hostup %s nightly 120 at=%d" % (target, start)) != "ok":
		raise failed("the scheduled hold was refused")
	r.seen["scheduled_at"] = start
	r.wait_file("off.2")
	r.wait_file("boot.3")
	r.seen["woke_clock_late_s"] = int(time.time()) - start


def target(r):
	"""HOSTUP'S HELD SIDE: a member that names how it is woken, switches
	itself off when idle -- `sync; poweroff -f`, after setting its clock's
	alarm from FZN_HOSTUP_NEXT -- and starts again at each power-on: its store
	is in the volume, and each boot counts itself there."""
	r.address("eth1", r.opts["ADDR"])
	store, sock = os.path.join(r.volume, "target-store"), "/tmp/fzn.sock"
	boot = 1
	while os.path.exists(os.path.join(r.volume, "boot.%d" % boot)):
		boot += 1
	if boot == 1:
		os.mkdir(store)
		prekey = run(r.fuzznetd, "--fuzznet-dir=" + store, "--prekey", *CAPABILITY).splitlines()[-1]
		r.put_file("prekey.target", prekey)
		card = r.wait_file("card.target")
		run(r.fuzznetd, "--fuzznet-dir=" + store, "--accept=" + card, "--join", *CAPABILITY)
	# THE SWITCH-OFF: its clock's alarm for the next hold, then off -- the
	# boot's own mark of it left first, for the host to read.
	off = ("echo $FZN_HOSTUP_NEXT > %s/off.%d.tmp && mv %s/off.%d.tmp %s/off.%d; sync; "
	       "[ -n \"$FZN_HOSTUP_NEXT\" ] && rtcwake -m no -t $FZN_HOSTUP_NEXT; poweroff -f"
	       % (r.volume, boot, r.volume, boot, r.volume, boot))
	root_host, root_port = r.opts["ROOT_ADDR"].split(":")
	# A SERVER, as a backup machine is: a port of its own, kept across power-ons,
	# and its address said. One serving no socket was never heard by its
	# holder after a power-on (sec 1826, open).
	# A CLIENT, with no PORT: serving no socket, it only asks -- heard by its
	# holder through its own frames (sec 1826).
	serve = ["--udp-port=" + r.opts["PORT"]] if "PORT" in r.opts else []
	r.daemon(store, sock, ["--root-at", root_host, root_port] + serve + ["--switch-off=" + off])
	key = ask(sock, "get identity").split()
	r.put_file("boot.%d" % boot, str(int(time.time())))
	if boot == 1:
		r.put_file("key.target", key[1])
		mac = open("/sys/class/net/eth1/address").read().strip()
		lines = ["set setting host host/wake lan %s %s:9" % (mac, r.opts["BROADCAST"]),
		         "set setting host host/idle-off 60"]
		if "PORT" in r.opts:
			lines.append("set setting host net/address %s %s" % (r.opts["ADDR"].split("/")[0], r.opts["PORT"]))
		for line in lines:
			if ask(sock, line) != "ok":
				raise failed("%r was refused" % line)
	if boot == 2:
		r.wait_file("phase.3")
		if ask(sock, "remove setting host host/wake") != "ok":
			raise failed("taking host/wake away was refused")
		r.put_file("nowake", "1")
	# UNTIL SWITCHED OFF, or told to stop: off, this process ends with it.
	while r.left() > 0 and not os.path.exists(os.path.join(r.volume, "stop")):
		time.sleep(0.5)


ROLES = {"gateway": gateway, "root": root, "member": member, "node": node, "holder": holder,
         "target": target}


def main(argv):
	if len(argv) < 4 or argv[1] not in ROLES:
		print("usage: hull_node.py gateway|root|member|node|holder|target VOLUME FUZZNETD [NAME=VALUE ...]",
		      file=sys.stderr)
		return 2
	opts = dict(a.split("=", 1) for a in argv[4:])
	# A MACHINE EACH: every one of them has the host's root, and so its machine-id, by
	# which two programs of one machine are told, and neither wakes the other.
	os.environ["FZN_MACHINE_ID"] = "hull-" + socket.gethostname()
	r = role(argv[1], argv[2], argv[3], opts)
	try:
		ROLES[argv[1]](r)
		r.finish(True)
	except (failed, OSError, subprocess.TimeoutExpired) as e:
		r.finish(False, str(e))
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
