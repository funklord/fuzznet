#!/usr/bin/env python3
"""The estate's permissions as a few lines of text, tried on estates of every size:
sec 1858, beside `tool/auth_division.py` in `make model`.

    python3 tool/auth_rules.py            the tables
    python3 tool/auth_rules.py --show     and each estate's rules as written

THE LANGUAGE, one rule a line:

    WHO  looks at | uses | manages  WHAT  [on WHERE]  [until DAY]  [for PERSON]

WHO is a person, a machine, a group of either, `all machines`, or somebody of
another estate this one knows (`acme/technicians`). WHAT is a service, or
`everything`. WHERE is a machine, a group, `their own`, or every machine where
nothing is said. Rules only add: none takes away. Around them:

    group NAME = MEMBER ...          of people, machines or other groups
    PERSON has MACHINE ...           what `their own` means
    MACHINE ... apart                in no `everything` and no unsaid WHERE: only
                                     a rule that names it, or a group of it, reaches

A RULE IS THE ESTATE'S and stays when whoever signed it goes; who signed is kept to
be read, and nothing hangs from it. One that says `for PERSON` is that person's: it
gives no more than they have there themselves at that moment, and ends with them
(the holder, 2026-12-16: not every rule an owner, as what follows from removing one
is unclear).

AN OPERATION IS A SERVICE'S, at one of three levels; a program ships that table
(`OPERATIONS`), so nobody reads the name of a procedure.

Each estate comes with PROBES, questions with the answer its people would expect, no
as often as yes: the rules are right when every probe is. The rules alone, no
keys. BOUNDED: no files, no processes; the largest estate is 2000 machines.
"""

import itertools
import re
import sys

LEVEL = {"looks at": 1, "uses": 2, "manages": 3}
WORD = {v: k for k, v in LEVEL.items()}

# WHAT PROGRAMS DO HERE TODAY, or have been asked to: service -> operation -> level.
OPERATIONS = {
	"network": {"status": 1, "join wifi": 2, "apply": 3, "set secret": 3},
	"power": {"who holds it": 1, "hold": 2, "wake": 2, "let go another's hold": 3, "turn off": 3},
	"disks": {"status": 1, "check an array": 2, "replace a disk": 3},
	"alarms": {"read": 1, "mark seen": 2},
	"logs": {"read": 1, "set retention": 3},
	"backup": {"status": 1, "take one": 2, "restore": 2, "delete": 3},
	"music": {"what plays": 1, "play": 2, "library": 3},
	"logins": {"who may": 1, "let a guest in": 2, "change": 3},
	"software": {"versions": 1, "install what is approved": 2, "publish": 3},
	"rules": {"read": 1, "write": 3},
}

RULE = re.compile(r"^(?P<who>all machines|\S+)\s+(?P<level>looks at|uses|manages)\s+(?P<what>\S+)"
                  r"(?:\s+on\s+(?P<where>each other|their own|\S+))?(?:\s+until\s+(?P<until>\d+))?"
                  r"(?:\s+for\s+(?P<owner>\S+))?$")


class Estate:
	def __init__(self, text, people, machines, outside=()):
		self.people, self.machines = set(people), set(machines)
		self.outside = {w: set(g) for w, g in outside}
		self.groups, self.own, self.apart, self.rules = {}, {}, set(), []
		self.lines, self.known_sets = [], {}
		for raw in text.strip().splitlines():
			line = " ".join(raw.split("#")[0].split())
			if line:
				self.lines.append(line)
				self.read(line)

	def read(self, line, signed="ada", at=0):
		m = re.match(r"^group (\S+) = (.+)$", line)
		if m:
			self.groups[m.group(1)] = m.group(2).split()
			return
		m = re.match(r"^(\S+) has (.+)$", line)
		if m:
			self.own.setdefault(m.group(1), set()).update(self.members(m.group(2).split()))
			return
		if line.endswith(" apart"):
			self.apart |= self.members(line.split()[:-1])
			return
		m = RULE.match(line)
		if not m:
			raise ValueError("no rule: %r" % line)
		r = m.groupdict()
		for name, of in (("who", r["who"]), ("where", r["where"])):
			if of and of not in ("all machines", "each other", "their own") and not self.known(of):
				raise ValueError("nobody is called %r: %r" % (of, line))
		if r["what"] != "everything" and r["what"] not in OPERATIONS:
			raise ValueError("no service %r: %r" % (r["what"], line))
		r.update(line=line, signed=signed, at=at, level=LEVEL[r["level"]], until=int(r["until"] or 0))
		self.rules.append(r)

	def known(self, name):
		return name in self.people or name in self.machines or name in self.groups or name in self.outside

	def set_of(self, name):
		"""`members` of one name, remembered: the groups stand once read."""
		if name not in self.known_sets:
			self.known_sets[name] = frozenset(self.members([name]))
		return self.known_sets[name]

	def members(self, names, seen=()):
		out = set()
		for n in names:
			if n == "all machines":
				out |= self.machines
			elif n in self.groups and n not in seen:
				out |= self.members(self.groups[n], seen + (n,))
			elif n in self.outside:
				out |= self.outside[n]
			else:
				out.add(n)
		return out

	def rule_gives(self, r, who, service, machine, today):
		if r["what"] not in ("everything", service) or (r["until"] and today > r["until"]):
			return 0
		if who not in self.set_of(r["who"]):
			return 0
		where = r["where"]
		# APART: reached by a rule that names it or a group of it, and by no other.
		if where == "their own":
			reached = machine in self.own.get(who, ())
		elif where in (None, "each other"):
			reached = machine not in self.apart or (r["who"] != "all machines" and who in self.own and machine in self.own[who])
			if where == "each other":
				reached = reached and machine in self.set_of(r["who"]) and machine != who
		else:
			reached = machine in self.set_of(where)
		return r["level"] if reached else 0

	def level(self, who, service, machine, today=1, own_only=False):
		"""The most `who` may, and the rule that says so."""
		best, why = 0, None
		for r in self.rules:
			got = self.rule_gives(r, who, service, machine, today)
			if got and r["owner"]:
				if own_only or r["owner"] not in self.people:
					continue
				# NO MORE THAN ITS PERSON HAS, by the estate's rules alone, so no
				# person's rule ever rests on another's.
				got = min(got, self.level(r["owner"], service, machine, today, own_only=True)[0])
			if got > best:
				best, why = got, r
		return best, why

	def may(self, who, operation, machine, today=1):
		service, op = operation.split(": ")
		return self.level(who, service, machine, today)[0] >= OPERATIONS[service][op]

	def reaches(self, r):
		"""The machines a rule touches, whoever asks of those it names."""
		if r["where"] == "their own":
			return set().union(*[self.own.get(w, set()) for w in self.set_of(r["who"])])
		if r["where"] == "each other":
			return (self.set_of(r["who"]) & self.machines) - self.apart
		if r["where"]:
			return self.set_of(r["where"]) & self.machines
		return self.machines - self.apart

	def permits_today(self):
		"""THE SAME SAID AS NOW: a setting a host for each service somebody may have there
		(`local/permit`, `remote/permit`, `visit/permit`), each listing who: how many."""
		said = set()
		for r in self.rules:
			services = OPERATIONS if r["what"] == "everything" else (r["what"],)
			said |= {(m, v) for m in self.reaches(r) for v in services}
		return len(said)

	def machine_fallen(self):
		"""ONE MACHINE'S ROOT IN OTHER HANDS, by what the machine itself is let do: the
		most others any one may then manage, in any service, and which machine; and of
		all of them, how many manage none."""
		worst, which, none = 0, "-", 0
		managing = [(self.set_of(r["who"]) & self.machines, self.reaches(r)) for r in self.rules if r["level"] == 3]
		managing = [(who, reach) for who, reach in managing if who]
		for m in self.machines:
			got = set().union(*[reach for who, reach in managing if m in who]) - {m}
			none += not got
			if len(got) > worst:
				worst, which = len(got), m
		return worst, which, none


# ---- the estates -----------------------------------------------------------

def names(prefix, n):
	return ["%s%d" % (prefix, i) for i in range(1, n + 1)]


def home():
	"""The holder's own, as it stands."""
	return Estate("""
		funk          manages   everything
		all machines  uses      power        on each other
		all machines  looks at  alarms       on each other
		nas           uses      backup       on ml350
	""", ["funk"], ["ml350", "nas", "backupbox", "laptop", "streamer"]), [
		("funk", "network: apply", "streamer", True), ("nas", "power: wake", "backupbox", True),
		("nas", "backup: take one", "ml350", True), ("nas", "backup: take one", "laptop", False),
		("streamer", "network: apply", "ml350", False), ("streamer", "power: turn off", "nas", False),
		("backupbox", "backup: delete", "ml350", False),
	]


def family():
	"""Two adults, two children, a lodger, and a friend who helps."""
	return Estate("""
		group adults = ada ben
		group kids = cleo dan
		group shared = tv speakers printer
		ada has lap-ada
		ben has lap-ben
		cleo has lap-cleo
		dan has lap-dan
		ledger apart
		adults        manages   everything
		kids          uses      everything   on their own
		kids          uses      music        on shared
		lodger        uses      music        on speakers
		lodger        uses      network      on router
		all machines  uses      power        on each other
		nas           uses      backup       on all-laptops
		group all-laptops = lap-ada lap-ben lap-cleo lap-dan
		eve/eve       looks at  everything   on router
		ada           manages   everything   on ledger
	""".replace("group all-laptops = lap-ada lap-ben lap-cleo lap-dan\n", "").replace(
		"ada has lap-ada", "group all-laptops = lap-ada lap-ben lap-cleo lap-dan\n\t\tada has lap-ada"),
		["ada", "ben", "cleo", "dan", "lodger"],
		["router", "nas", "tv", "speakers", "printer", "ledger", "lap-ada", "lap-ben", "lap-cleo", "lap-dan"],
		[("eve/eve", ["eve"])]), [
		("ben", "network: apply", "router", True), ("ben", "logs: read", "ledger", False),
		("ada", "disks: replace a disk", "ledger", True), ("cleo", "network: join wifi", "lap-cleo", True),
		("cleo", "network: join wifi", "lap-dan", False), ("cleo", "network: apply", "lap-cleo", False),
		("dan", "music: play", "tv", True), ("dan", "music: library", "tv", False),
		("lodger", "music: play", "tv", False), ("lodger", "network: join wifi", "router", True),
		("nas", "backup: take one", "lap-dan", True), ("nas", "backup: take one", "ledger", False),
		("eve", "network: status", "router", True), ("eve", "network: apply", "router", False),
		("eve", "network: status", "nas", False),
	]


def office():
	"""45 people on two sites, contractors, jobs that machines do, and superusers apart
	from the everyday users of the same people."""
	sales, dev, help_, temps = names("sal", 18), names("dev", 15), names("help", 4), names("temp", 3)
	people = ["ada", "ben", "cyd", "ada-admin", "ben-admin"] + sales + dev + help_ + temps
	laptops = ["lap-" + p for p in people if not p.endswith("-admin")]
	servers = names("srv", 6)
	machines = laptops + servers + ["nas1", "nas2", "router1", "router2", "watch", "deploy", "payroll", "printer1", "printer2"]
	text = """
		group admins = ada-admin ben-admin
		group helpdesk = %s
		group dev = %s
		group temps = %s
		group laptops = %s
		group servers = %s
		group storage = nas1 nas2
		group gateways = router1 router2
		group testing = srv5 srv6
		%s
		payroll apart
		admins        manages   everything
		admins        manages   everything   on payroll
		cyd           uses      backup       on payroll
		helpdesk      looks at  everything
		helpdesk      uses      everything   on laptops
		helpdesk      uses      logins
		dev           manages   everything   on testing
		dev           looks at  logs         on servers
		temps         looks at  logs         on testing   until 90
		staff         uses      everything   on their own
		all machines  uses      power        on each other
		storage       uses      backup
		nas2          uses      backup       on payroll
		watch         looks at  everything
		deploy        manages   software
		deploy        manages   network      on gateways  for ben-admin
		laptops       uses      software     on deploy
	""" % (" ".join(help_), " ".join(dev), " ".join(temps), " ".join(laptops), " ".join(servers),
	       "\n".join("%s has lap-%s" % (p, p) for p in people if not p.endswith("-admin")))
	text = text.replace("\t\tgroup laptops", "\t\tgroup staff = ada ben cyd %s helpdesk dev temps\n\t\tgroup laptops" % " ".join(sales))
	return Estate(text, people, machines), [
		("ada-admin", "network: apply", "router1", True), ("ada", "network: apply", "router1", False),
		("ada", "network: join wifi", "lap-ada", True), ("ada-admin", "logs: read", "payroll", True),
		("help1", "network: join wifi", "lap-sal7", True), ("help1", "network: apply", "lap-sal7", False),
		("help1", "logs: read", "payroll", False), ("help2", "logins: let a guest in", "router2", True),
		("dev3", "disks: replace a disk", "srv5", True), ("dev3", "disks: replace a disk", "srv1", False),
		("dev3", "logs: read", "srv1", True), ("sal2", "logs: read", "srv1", False),
		("sal2", "software: install what is approved", "lap-sal2", True), ("sal2", "software: versions", "lap-sal3", False),
		("temp1", "logs: read", "srv5", True), ("nas1", "backup: take one", "srv3", True),
		("nas1", "backup: take one", "payroll", False), ("nas2", "backup: take one", "payroll", True),
		("nas2", "backup: delete", "srv3", False), ("cyd", "backup: restore", "payroll", True),
		("cyd", "logs: read", "payroll", False), ("watch", "alarms: read", "srv2", True),
		("watch", "power: turn off", "srv2", False), ("watch", "alarms: read", "payroll", False),
		("deploy", "software: publish", "lap-dev2", True), ("deploy", "network: apply", "router1", True),
		("deploy", "network: apply", "srv1", False), ("lap-sal1", "software: versions", "deploy", True),
		("lap-sal1", "power: wake", "srv1", True), ("lap-sal1", "power: turn off", "srv1", False),
	]


def customer():
	"""One of a provider's customers: the provider is another estate, whose technicians
	come and go without this one being told."""
	return Estate("""
		group owners = olga
		group tills = %s
		%s
		olga            manages   everything
		clerks          uses      everything  on their own
		acme/technicians  uses    everything
		acme/technicians  manages network     on router
		acme/watch      looks at  everything
		all machines    uses      power       on each other
		nas             uses      backup
	""" % (" ".join(names("till", 6)),
	       "group clerks = %s\n%s" % (" ".join(names("clerk", 6)),
	                                  "\n".join("clerk%d has till%d" % (i, i) for i in range(1, 7)))),
		["olga"] + names("clerk", 6), ["router", "nas"] + names("till", 6),
		[("acme/technicians", ["tess", "tom"]), ("acme/watch", ["acme-watch"])]), [
		("tess", "network: apply", "router", True), ("tess", "network: apply", "till1", False),
		("tom", "disks: check an array", "nas", True), ("tom", "disks: replace a disk", "nas", False),
		("acme-watch", "alarms: read", "till3", True), ("acme-watch", "network: join wifi", "till3", False),
		("clerk2", "network: join wifi", "till2", True), ("clerk2", "network: join wifi", "till3", False),
		("olga", "logins: change", "router", True), ("ursula", "network: status", "router", False),
	]


def fleet():
	"""2000 machines of a few kinds, looked after by twelve people and by each other."""
	web, db, edge, build = names("web", 1200), names("db", 100), names("edge", 680), names("build", 18)
	return Estate("""
		group web = %s
		group db = %s
		group edge = %s
		group build = %s
		group oncall = %s
		group dba = %s
		group root = root-a root-b
		control1 control2 apart
		root      manages   everything
		root      manages   everything  on control1
		root      manages   everything  on control2
		oncall    looks at  everything
		oncall    manages   power
		oncall    uses      network     on edge
		dba       manages   everything  on db
		control1  manages   software
		control2  manages   software
		build     uses      software    on control1
		web       looks at  disks       on db
		edge      uses      power       on each other
		db        uses      backup      on each other
	""" % tuple(" ".join(x) for x in (web, db, edge, build, names("op", 7), names("dba", 3))),
		["root-a", "root-b"] + names("op", 7) + names("dba", 3), web + db + edge + build + ["control1", "control2"]), [
		("op3", "power: turn off", "web900", True), ("op3", "software: publish", "web900", False),
		("op3", "logs: read", "control1", False), ("dba1", "disks: replace a disk", "db7", True),
		("dba1", "disks: status", "web1", False), ("control1", "software: publish", "edge500", True),
		("control1", "network: apply", "edge500", False), ("web5", "disks: status", "db7", True),
		("web5", "power: wake", "db7", False), ("edge1", "power: hold", "edge2", True), ("edge1", "power: hold", "web2", False),
		("db1", "backup: take one", "db2", True), ("db1", "backup: take one", "web2", False),
		("root-a", "rules: write", "control2", True), ("op3", "rules: write", "web1", False),
	]


ESTATES = {"the holder's home": home, "a family": family, "an office": office, "a provider's customer": customer,
           "a fleet": fleet}

# WHAT PEOPLE WILL ASK FOR THAT THE LANGUAGE DOES NOT SAY, found writing the above: each
# with what stands in for it, or nothing.
UNSAID = (
	("turn off only at night", "hours", None),
	("two people to delete the backups", "a second signature", "k of n, which votes have (sec 403)"),
	("restore one's own files and nobody else's", "whose data, inside one machine", "the program's own to judge"),
	("turn off, and not let go another's hold", "two things at one level", "split the service: `power` in two"),
	("everybody but the temps", "taking away", "a group without them"),
	("at most three machines a day", "how often", None),
)


# ---- somebody goes ----------------------------------------------------------

def leaving(policy, stolen):
	"""ben-admin, who signed every third line of the office's rules, goes: in good order,
	or his key stolen on day 10 and two rules signed by the thief since. Under each
	policy: what the office needed that stops, and whether a way in is left."""
	e, probes = office()
	for i, r in enumerate(e.rules):
		r["signed"], r["at"] = ("ben-admin" if i % 3 == 0 else "ada-admin"), 1
	if stolen:
		e.read("sal18 manages network on gateways", signed="ben-admin", at=11)
		e.read("srv6 manages everything", signed="ben-admin", at=12)
	needed = [p for p in probes if p[3] and p[0] != "ben-admin" and e.may(*p[:3])]
	mine = [r for r in e.rules if r["signed"] == "ben-admin" and not r["owner"]]
	if policy == "every rule its signer's":
		e.rules = [r for r in e.rules if r["signed"] != "ben-admin"]
	elif policy == "the estate's, but since the theft" and stolen:
		e.rules = [r for r in e.rules if not (r["signed"] == "ben-admin" and r["at"] >= 10)]
	e.people.discard("ben-admin")
	stops = [p for p in needed if not e.may(*p[:3])]
	# WHAT WAS HIS TO END: `for ben-admin`.
	his = [p for p in stops if p[0] == "deploy" and p[1].startswith("network")]
	way_in = e.may("sal18", "network: apply", "router1") or e.may("srv6", "network: apply", "router1")
	return {"stops": len(stops) - len(his), "of": len(needed), "his own ends": bool(his),
	        "a way in": way_in, "to look through": len(mine) if policy != "every rule its signer's" else 0}


LEAVING = ("every rule its signer's", "every rule the estate's", "the estate's, but since the theft")


# ---- roots that are equal ----------------------------------------------------
#
# The same question one step up: a root's standing, and everything it approved.

def add_trees(n):
	"""Every way n roots were added, each by one before it: parent[i] for i in 1..n-1."""
	return itertools.product(*[range(i) for i in range(1, n)])


def root_falls(rule, parent, gone, since):
	"""Which other roots fall when `gone` is removed. `since`: None, gone in good order;
	k, stolen after the first k of its adds, the rest being the thief's."""
	n = len(parent) + 1
	children = [i for i in range(1, n) if parent[i - 1] == gone]
	thiefs = set(children[since:]) if since is not None else set()

	def under(roots):
		out = set(roots)
		for i in range(1, n):
			if parent[i - 1] in out:
				out.add(i)
		return out
	if rule == "by ancestry, nothing kept":
		fallen = under(children)
	elif rule == "by ancestry, kept to the theft":
		fallen = under(thiefs)
	elif rule == "each by itself":
		fallen = set()
	else:  # each by itself, but since the theft
		fallen = under(thiefs)
	honest = {i for i in range(n) if i != gone} - under(thiefs)
	return len(fallen & honest), len(under(thiefs) - fallen)


def guessed(off, n=4):
	"""THE TIME OF A THEFT GUESSED, `off` acts early (-) or late (+): honest roots lost
	and a thief's left, over every history and every theft."""
	lost = left = cases = 0
	for parent in add_trees(n):
		for gone in range(n):
			kids = sum(1 for p in parent if p == gone)
			for since in range(kids + 1):
				said = max(0, min(kids, since + off))
				mine, said_fall = root_fallen(parent, gone, since), root_fallen(parent, gone, said)
				lost += len(said_fall - mine)
				left += len(mine - said_fall)
				cases += 1
	return lost / cases, left / cases


def root_fallen(parent, gone, since):
	"""The roots that fall when those `gone` added from its `since`th act do."""
	out = set([i for i in range(1, len(parent) + 1) if parent[i - 1] == gone][since:])
	for i in range(1, len(parent) + 1):
		if parent[i - 1] in out:
			out.add(i)
	return out


ROOT_RULES = ("by ancestry, nothing kept", "by ancestry, kept to the theft", "each by itself", "each by itself, but since the theft")


def equal_roots(rule, n=4):
	"""Honest roots lost and a thief's left, over every history of n roots, by which root
	is removed: equal where no root's number differs from another's."""
	lost, left, cases = [0] * n, 0, [0] * n
	for parent in add_trees(n):
		for gone in range(n):
			kids = sum(1 for p in parent if p == gone)
			for since in [None] + list(range(kids)):
				h, t = root_falls(rule, parent, gone, since)
				lost[gone] += h
				left += t
				cases[gone] += 1
	return {"first root costs": lost[0] / cases[0], "last root costs": lost[-1] / cases[-1], "thief's roots left": left}


# ---- where the keys to an account are kept --------------------------------------
#
# A person with five machines. HOLDS: which can say who the person's devices are
# (a root's standing); `paper`, a key on none of them, put away.

KEEPING = {
	"the first machine alone (today, unasked)": ({0}, False),
	"two machines chosen": ({0, 1}, False),
	"every machine": ({0, 1, 2, 3, 4}, False),
	"the first, and one put away": ({0}, True),
	"two chosen, and one put away": ({0, 1}, True),
	"one put away, and no machine": (set(), True),
}


def keeping(machines=5):
	"""Over every one and every two machines lost: in how many nobody is left who can say
	whose the rest are; over every one stolen, in how many the thief can say it."""
	out = {}
	for name, (holds, paper) in KEEPING.items():
		row = {}
		for n in (1, 2):
			ways = list(itertools.combinations(range(machines), n))
			row[n] = (sum(1 for w in ways if not paper and not holds - set(w)), len(ways))
		row["stolen"] = (len(holds), machines)
		out[name] = row
	return out


# A PERSON AND THEIR MACHINES' ESTATE APART (sec 1854's A), either of which may be
# islanded: nobody left who can say what belongs to it. Two devices of the person's (0, 1)
# and three machines (2, 3, 4). HOLDS: the person's keys, the estate's, and whether the
# person, while they have their account, may speak for the estate as its keys may.
# `P` and `E` are a key of either put away.

ISLANDS = {
	"each on its first machine": ({0}, {2}, False),
	"the estate by its person alone": ({0}, set(), True),
	"each on its first, and the person for both": ({0}, {2}, True),
	"each on two": ({0, 1}, {2, 3}, False),
	"the person on two, the estate on one and by them": ({0, 1}, {2}, True),
	"the same, and the person's put away": ({0, 1, "P"}, {2}, True),
}


def islanded():
	"""Over every two of the five lost: how often the person's account is, how often the
	estate is, and how often both are."""
	out = {}
	for name, (person, estate, speaks) in ISLANDS.items():
		p = e = both = 0
		ways = list(itertools.combinations(range(5), 2))
		for w in ways:
			no_person = not person - set(w)
			no_estate = not estate - set(w) and (no_person or not speaks)
			p, e, both = p + no_person, e + no_estate, both + (no_person and no_estate)
		out[name] = (p, e, both, len(ways))
	return out


# ---- tables, pinned -----------------------------------------------------------

def tables():
	t = {"estates": {}, "leaving": {}, "roots": {r: equal_roots(r) for r in ROOT_RULES},
	     "guessed": {o: guessed(o) for o in (-1, 0, 1)}}
	for name, make in ESTATES.items():
		e, probes = make()
		wrong = [p for p in probes if e.may(*p[:3]) != p[3]]
		t["estates"][name] = {"people": len(e.people), "machines": len(e.machines), "rules": len(e.rules),
		                      "groups": len(e.groups), "probes": len(probes), "wrong": wrong,
		                      "as settings": e.permits_today(), "fallen": e.machine_fallen()}
	t["keeping"], t["islanded"] = keeping(), islanded()
	for p in LEAVING:
		for stolen in (False, True):
			t["leaving"][(p, stolen)] = leaving(p, stolen)
	return t


def show(t):
	print("rules: an estate's permissions as text, and as the settings of today:")
	print("%-24s %7s %9s %6s %7s %8s %6s %12s" % ("estate", "people", "machines", "rules", "groups", "probes", "wrong", "as settings"))
	for n, r in t["estates"].items():
		print("%-24s %7d %9d %6d %7d %8d %6d %12d" % (n, r["people"], r["machines"], r["rules"], r["groups"], r["probes"],
		                                              len(r["wrong"]), r["as settings"]))
	print("rules: one machine's root in other hands -- how many others it then manages, in anything:")
	for n, r in t["estates"].items():
		worst, which, none = r["fallen"]
		print("%-24s today %4d   by these rules %4d at worst%s, and none from %d of %d machines"
		      % (n, r["machines"] - 1, worst, " (%s)" % which if worst else "", none, r["machines"]))
	print("rules: an admin who signed a third of the office's goes:")
	for (p, stolen), r in t["leaving"].items():
		print("%-36s %-13s stops %2d of %d  a way in left: %-5s  to look through: %d"
		      % (p, "stolen" if stolen else "in good order", r["stops"], r["of"], r["a way in"], r["to look through"]))
	print("rules: a root removed, over every history of four roots -- honest roots lost with it:")
	for n, r in t["roots"].items():
		print("%-38s the first %.2f  the last %.2f  a thief's left: %d"
		      % (n, r["first root costs"], r["last root costs"], r["thief's roots left"]))
	print("rules: and the time of the theft guessed, honest roots lost / a thief's left, a removal: %s"
	      % "; ".join("%s %.2f / %.2f" % ((w,) + t["guessed"][o]) for w, o in (("an act early", -1), ("right", 0), ("an act late", 1))))
	print("rules: five machines of one person's, by which hold the keys to the account:")
	for n, r in t["keeping"].items():
		print("%-42s account lost with one machine %d of %d, with two %d of %d; a theft takes a key %d of %d"
		      % ((n,) + r[1] + r[2] + r["stolen"]))
	print("rules: a person of two devices and an estate of three machines, any two of the five lost:")
	for n, r in t["islanded"].items():
		print("%-50s the person islanded %d, the estate %d, both %d, of %d" % ((n,) + r))
	print("rules: asked for and not said by the language: %s" % "; ".join(u[0] for u in UNSAID))


EXPECT_RULES = {"the holder's home": 4, "a family": 9, "an office": 17, "a provider's customer": 7, "a fleet": 13}


def moved(t):
	out = ["%s: %r answered otherwise than expected" % (n, p) for n, r in t["estates"].items() for p in r["wrong"]]
	out += ["%s: %d rules, pinned %d" % (n, r["rules"], EXPECT_RULES[n]) for n, r in t["estates"].items()
	        if r["rules"] != EXPECT_RULES[n]]
	if t["estates"]["a family"]["fallen"][0] or t["estates"]["the holder's home"]["fallen"][0]:
		out.append("a machine at home manages another")
	good = t["leaving"][("the estate's, but since the theft", True)]
	if good["stops"] or good["a way in"] or not good["his own ends"]:
		out.append("leaving: %r" % good)
	if not t["leaving"][("every rule its signer's", False)]["stops"] or not t["leaving"][("every rule the estate's", True)]["a way in"]:
		out.append("leaving: the controls no longer fail")
	if any(t["keeping"]["two chosen, and one put away"][n][0] for n in (1, 2)) or not t["keeping"]["two machines chosen"][2][0]:
		out.append("keeping: %r" % t["keeping"])
	if any(t["islanded"]["the same, and the person's put away"][:3]) or not all(t["islanded"]["each on its first machine"]):
		out.append("islanded: %r" % t["islanded"])
	best = t["roots"]["each by itself, but since the theft"]
	if best["first root costs"] or best["last root costs"] or best["thief's roots left"]:
		out.append("roots: %r" % best)
	return out


def main(argv):
	if argv not in ([], ["--show"]):
		print("usage: auth_rules.py [--show]", file=sys.stderr)
		return 2
	t = tables()
	show(t)
	if argv:
		for name, make in ESTATES.items():
			print("\n%s:" % name)
			for line in make()[0].lines:
				print("    " + (line if len(line) < 110 else line[:100] + " ..."))
	for line in moved(t):
		print("auth_rules: moved: " + line)
	return 1 if moved(t) else 0


if __name__ == "__main__":
	sys.exit(main(sys.argv[1:]))
