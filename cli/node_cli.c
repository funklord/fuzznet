/* The node's command line, every node command from a shell: node_cli.h, sec
 * 1583. Written by fuzzypickles as `fzp` (its cli/main.c, to its 4d34cf51);
 * its citations of its own sections say "fuzzypickles sec N". */
/* realpath, gmtime_r, nanosleep and PATH_MAX under -std=c11. */
#define _DEFAULT_SOURCE

#include "node_cli.h"

#include <errno.h>
#include <ctype.h>
#include <stdarg.h>
#include <inttypes.h>
#include <limits.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <glob.h> /* a pattern a shell did not expand; Windows has no glob */
#include <termios.h> /* a password typed and not shown */
#include <signal.h>   /* hostup-run hands a signal on to its command */
#include <sys/wait.h>
#endif
#include "../local/rpc_compat.h"
#include <signal.h> /* an add stopped by ^C is cancelled at the node */
#include <time.h>
#include <unistd.h>

#include "../local/rpc.h" /* the typed calls: every request a command makes */
#include "deploy.h"
#include "task_cli.h"
#include "../local/notes_out.h" /* a folder taken out as files */
#include "../local/rpc_types.h"
#include "../notes/note.h" /* fuzznet's note: types, flags, items */
#include "../pim/person.h" /* an address-book entry, and vCard (sec 1621) */
#include "../pim/event.h" /* a calendar event, and iCalendar (sec 1626) */
#include "../pim/task.h" /* a task (sec 1629) */
#include "../pim/mail.h" /* a mail message (sec 1636) */
#include "../pim/item_lines.h" /* an item as lines (sec 1626) */
#include "../messages/names.h"      /* whom a group's line names */
#include "../messages/reply.h"      /* a reply, a reaction, by a line's id */
#include "../messages/attachment.h" /* fuzznet's file reference, a line's attachment */
#include "../wire/drawable.h"     /* what hides how a name ends (sec 2086) */
#include "../local/rpc_sticker_read.h"     /* manifests of any size, allocated */

#include "../local/rpc_encoding.h"
#include "../hex/hex.h"
#include "../local/rpc_err.h"
#include "../local/client.h" /* the node asked once more, for what runs it */
#include "../local/peer.h"
#include "../location/location.h" /* location-record builds a fix */
#include "../media/placeless.h"    /* a file sent without where it was taken */
#include "../term/sent_smaller.h"   /* and a photograph past a screen drawn smaller */
#include "../search/filter.h"     /* a search as typed, sec 1588 */

/* THE PROGRAM THIS IS RUN AS, its face: whose name every message opens
 * with, as each did when the program was its own (sec 1583). */
static const fzn_node_cli_face_t *g_face;

/* A MISTAKE SAID: the program's name, then the words, to stderr. */
static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...) {
	va_list ap;
	fprintf(stderr, "%s: ", g_face->name);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}

/* THE CONTACTS WHO ARE CONTACTS: a list with the suspended and the asked
 * left out, so a name means somebody one can write to. */
static int peer_list_active(fzn_rpc_t *c, fzn_rpc_peer_list_resp_t *out) {
	const int rc = fzn_rpc_peer_list(c, out);
	if (rc != FZN_RPC_OK) return rc;
	size_t kept = 0;
	for (size_t i = 0; i < out->count; i++)
		if (out->entries[i].state == FZN_RPC_CONTACT_ACTIVE) out->entries[kept++] = out->entries[i];
	out->count = kept;
	return rc;
}

/* NO NAME IS BOTH A CONTACT'S AND A GROUP'S (sec 893: refused at use): 1
 * where NAME is taken on the other side -- a contact's, for a group being
 * named; a group's, for a contact -- 0 where not, -1 where the node could
 * not say. */
static int name_clash(fzn_rpc_t *c, const char *name, size_t len, int for_group) {
	if (len == 0) return 0;
	if (for_group) {
		static fzn_rpc_peer_list_resp_t peers;
		if (peer_list_active(c, &peers) != FZN_RPC_OK) return -1;
		for (size_t i = 0; i < peers.count; i++)
			if (peers.entries[i].name_len == len && memcmp(peers.entries[i].name, name, len) == 0) return 1;
		return 0;
	}
	static fzn_rpc_group_list_resp_t groups;
	if (fzn_rpc_group_list(c, &groups) != FZN_RPC_OK) return -1;
	for (size_t i = 0; i < groups.count; i++)
		if (groups.entries[i].name_len == len && memcmp(groups.entries[i].name, name, len) == 0) return 1;
	return 0;
}

/* A LENGTH as a person reads it, H:MM:SS or M:SS; "-" for none. */
static const char *say_length(uint64_t ms, char *out, size_t cap) {
	if (!ms) return "-";
	const uint64_t sec = ms / 1000u;
	if (sec >= 3600u)
		snprintf(out, cap, "%u:%02u:%02u", (unsigned)(sec / 3600u), (unsigned)(sec / 60u % 60u),
		         (unsigned)(sec % 60u));
	else
		snprintf(out, cap, "%u:%02u", (unsigned)(sec / 60u), (unsigned)(sec % 60u));
	return out;
}

static const char *album_by(const fzn_rpc_music_entry_t *e) {
	return e->album_artist[0] ? e->album_artist : e->artist;
}

/* THE MUSIC BY ALBUM: its artist, the album, disc and track, then title. */
static int music_order(const void *a, const void *b) {
	const fzn_rpc_music_entry_t *x = a, *y = b;
	int c = strcmp(album_by(x), album_by(y));
	if (!c) c = strcmp(x->album, y->album);
	if (!c) c = (int)x->disc - (int)y->disc;
	if (!c) c = (int)x->track - (int)y->track;
	if (!c) c = strcmp(x->title[0] ? x->title : x->name, y->title[0] ? y->title : y->name);
	return c;
}

/* THE PHOTOGRAPHS by when taken, the unsaid last, then by name. */
static int photo_order(const void *a, const void *b) {
	const fzn_rpc_photo_entry_t *x = a, *y = b;
	if (!x->taken[0] != !y->taken[0]) return x->taken[0] ? -1 : 1;
	int c = strcmp(x->taken, y->taken);
	return c ? c : strcmp(x->name, y->name);
}

/* To stderr for a mistake, and to stdout with status 0 for --help, which is
 * what a reader asked for and what the manual page is generated from. The
 * face's own commands follow fuzznet's. */
static void usage_list(FILE *out, const char *prog);
static void usage_to(FILE *out, const char *prog) {
	fprintf(out,
	        "usage: %s <command> [--node-socket PATH]\n"
	        "A command asks the node at PATH, or at %s, or at\n"
	        "fuzznet's default socket.\n",
	        prog, g_face->socket_env ? g_face->socket_env : "FUZZNET_NODE_SOCKET");
	usage_list(out, prog);
	if (g_face->usage) fputs(g_face->usage, out);
}

/* IN PIECES, each within the 4095 bytes C asks a compiler to take. */
static const char *const usage_pieces[] = {
	      "commands:\n"
	      "  status\n"
	      "  load-show [--every S]                      (how hard each of your machines\n"
	      "                 works: its load, processors, memory and graphics, two\n"
	      "                 seconds measured; with --every again each S, until stopped)\n"
	      "  metered-show                               (whether this host's connection is paid\n"
	      "                 by amount, who says so, and what waits for another)\n"
	      "  metered-set --value yes|no|default         (say so for this host, whatever the\n"
	      "                 system says; default follows the system)\n"
	      "  metered-now [--off]                        (move the large files that wait,\n"
	      "                 over this connection all the same; --off waits after all)\n"
	      "  sync-load                                  (what waits to sync and whether the\n"
	      "                                             rounds clear it; 1 when they do not)\n"
	      "  rule-load [--estate | --host KEY]          (the load each rule makes: what it\n"
	      "                 asked and served, stored and pruned, and the time spent on it,\n"
	      "                 over the last day and hour, heaviest first. Here, on one host\n"
	      "                 of yours, or summed over every one with --estate)\n"
	      "  location-show [--origin NAME]              (omit --origin for this host)\n"
	      "  location-share --name PEER (--enable | --disable)\n"
	      "                 [--precision exact|coarse|region]  (coarse ~1km, region ~10km)\n"
	      "  location-fetch --name NAME\n"
	      "  location-record --lat DEGREES --lon DEGREES [--accuracy M] [--altitude M]\n"
	      "                (record a position for this host by hand, now -- what\n"
	      "                 the phone app does with each fix its platform gives it.\n"
	      "                 Refused while location is switched off)\n"
	      "  relay-status                               (what this host is carrying for\n"
	      "                others, and how close each peer is to its quota)\n",
	      "  machine-apart --at MACHINE [--name NAME] [--to MACHINE] [--value yes]\n"
	      "                (from a device of yours in charge: MACHINE out of your own\n"
	      "                 hosts and into an estate of its own, or beside the one of --to,\n"
	      "                 which is so already; yours to manage, with none of your notes or\n"
	      "                 messages on it. First what only it has is brought here; with\n"
	      "                 --value yes it then goes, and may come back)\n"
	      "  machine-apart-back --at MACHINE            (as it was, whole)\n"
	      "  machine-apart-end --at MACHINE --value yes (what it kept of yours let go,\n"
	      "                 for good, and its old key out of your hosts)\n"
	      "  host-leave [--value yes|anyway]            (THIS host out of your estate, by its\n"
	      "                own word: first another device in charge is asked whether it\n"
	      "                has everything that is here. With --value yes it then takes this\n"
	      "                host out, and everything here is wiped and the daemon stops;\n"
	      "                with anyway, though something is only here, which goes with it)\n",
	      "  backup --out FILE                          (this host whole, in one new file\n"
	      "                sealed by a passphrase asked for here, or one line of a pipe)\n"
	      "  restore --from FILE --value yes            (a backup's host, on one nobody has\n"
	      "                used yet: it starts again as that host. Without --value yes it\n"
	      "                says first what to do where the old one may still run)\n"
	      "  identity-backup --out DIR                  (copy this host's whole state\n"
	      "                directory somewhere safe. The daemon copies it, so nothing\n"
	      "                has to be stopped; DIR must be one only you can read)\n"
	      "  identity-reset --identity USER_PUBKEY      (DISCARD this host's whole\n"
	      "                state and stop the daemon. USER_PUBKEY is the one `status`\n"
	      "                shows, as the confirmation; back up first. Settings are kept)\n"
	      "  config-schema [--key PREFIX]               (walk the setting registry)\n"
	      "  config-get --key KEY\n"
	      "  config-set --key KEY --value V [--if-current OLD]\n"
	      "                (KEY as config-schema lists it, net.address; net/address is\n"
	      "                 taken too. This machine's name is host.name; where it is\n"
	      "                 reached net.address, HOST:PORT as every --address takes it)\n"
	      "  config-clear --key KEY                     (follow the default again:\n"
	      "                the product's, where its profile gives one)\n"
	      "  prekey-show\n"
	      "  peer-list\n"
	      "  peer-remove --name NAME\n"
	      "  peer-block --name NAME|KEY | peer-unblock --name NAME|KEY | peer-blocked\n"
	      "                (nothing they ask reaches you, on any device of yours; a contact\n"
	      "                is one no longer, and they are told nothing)\n"
	      "  contact-check --name NAME [--code THEIRS | --value yes|no]\n"
	      "                 (a number that is the same at both ends unless somebody stands\n"
	      "                 between: shown, held against theirs, or said to be checked)\n"
	      "  peer-rename --host KEY --name NEW_NAME    (a contact by its key, which is how\n"
	      "                two sharing a name come apart; peer-list prints the key)\n"
	      "  search --text WORDS [--peer NAME]         (this user's lines, notes, stickers and\n"
	      "                                             contacts on every host of theirs; with\n"
	      "                                             --peer, what is shared with that contact,\n"
	      "                                             asked of their hosts alone. NAME:VALUE in\n"
	      "                                             WORDS keeps a hit at that facet, -NAME:VALUE\n"
	      "                                             leaves it out, bpm:120..130 is a span; a\n"
	      "                                             filter alone lists the library's files,\n"
	      "                                             or lines by what they hold, holds:link)\n"
	      "  message-send --to NAME --text TEXT [--later WHEN]\n"
	      "                (WHEN: 18:30, the next time it is that; \"2027-01-04 08:00\"; or in\n"
	      "                so long, +90m, +2h, +3d. Whichever of your devices is on by then\n"
	      "                sends it. message-reply, group-send and file-send take it too)\n"
	      "  message-later                              (the lines that wait for their time and\n"
	      "                those not sent, each with its id)\n"
	      "  message-later-change --id HEX [--text TEXT] [--later WHEN]\n"
	      "  message-later-now --id HEX                 (sent at once)\n"
	      "  message-later-withdraw --id HEX            (not to be sent)\n",
	      "  message-reply (--to NAME | --to-group NAME) --id HEX --text TEXT\n"
	      "                (answer a line, by the id inbox --ids or group-lines prints)\n"
	      "  message-react (--to NAME | --to-group NAME) --id HEX [--value MARK]\n"
	      "                (react to a line; no --value takes your reaction back)\n"
	      "  message-poll (--to NAME | --to-group NAME) --text QUESTION --option TEXT\n"
	      "                --option TEXT [--option TEXT...] [--several] [--later WHEN]\n"
	      "                (ask a question with its answers; --several lets each person\n"
	      "                choose more than one)\n"
	      "  message-vote (--to NAME | --to-group NAME) --id HEX [--choice N[,N...]]\n"
	      "                (answer a poll by the numbers of its options; no --choice takes\n"
	      "                your vote back)\n"
	      "  message-votes (--to NAME | --to-group NAME) --id HEX\n"
	      "                (a poll's options, how many chose each, and who)\n"
	      "  message-poll-end (--to NAME | --to-group NAME) --id HEX --force\n"
	      "                (end a poll of yours: no vote after it counts)\n"
	      "  message-pin-line (--to NAME | --to-group NAME) [--id HEX | --value off]\n"
	      "                (the line at the top of the conversation for everybody in it:\n"
	      "                which it is, another one, or none any more)\n"
	      "  message-introduce --to NAME --peer NAME\n"
	      "                (say who one contact of yours is to another, who may then ask\n"
	      "                them to be a contact: your hosts carry the asking, and they decide)\n"
	      "  contact-meet --to NAME --id HEX [--name LOCAL_NAME] [--propose-name NAME]\n"
	      "                (ask somebody NAME introduced to be a contact, by the id of the\n"
	      "                line that says so; NAME is what they read you as)\n"
	      "  message-delete (--to NAME | --to-group NAME) --id HEX\n"
	      "                (one line, for you alone, on all your devices)\n"
	      "  message-clear (--to NAME | --to-group NAME) --force\n"
	      "                (every line and call there up to now, likewise; they keep theirs)\n",
	      "  message-keep (--to NAME | --to-group NAME) --id HEX\n"
	      "  message-keep-no-more (--to NAME | --to-group NAME) --id HEX\n"
	      "                (one line kept past every rule and every message-clear, with its\n"
	      "                file, for you alone, on all your devices; its sender taking it\n"
	      "                back takes it all the same)\n"
	      "  message-heard (--to NAME | --to-group NAME) --id HEX\n"
	      "                (a voice message that came in, listened to: inbox and group-lines say\n"
	      "                so of it no more, on all your devices; they are not told)\n"
	      "  message-kept                               (the lines kept, last kept first, from\n"
	      "                every conversation, each with its id; search them with\n"
	      "                search --text \"mark:kept WORDS\")\n"
	      "  message-fade (--to NAME | --to-group NAME) [--value 1h|1d|1w|30d|off]\n"
	      "                (lines written from now on go from your devices after that long, and\n"
	      "                they are told; theirs go only if they do the same. No --value: how it is)\n"
	      "  message-unsend (--to NAME | --to-group NAME) --id HEX\n"
	      "                (take back your own line, within the hour; message.unsend must\n",
	      "                be on here and at their end)\n"
	      "  message-disown (--contact NAME | --to-group NAME) --id HEX\n"
	      "                (a line sent in your name from a device you took out, which inbox\n"
	      "                marks so: the contact, or each member who is one, asked to mark it\n"
	      "                as not from you)\n"
	      "  message-edit (--to NAME | --to-group NAME) --id HEX --text TEXT\n"
	      "                (say your own line again, within a day; shown changed, marked\n"
	      "                edited, where its reader knows an edit)\n"
	      "  message-export (--to NAME | --to-group NAME) --out PATH\n"
	      "                (the conversation written to a new file as text, oldest line first:\n"
	      "                who and when, a file by its name and size)\n"
	      "  message-mute (--to NAME | --to-group NAME) [--for TIME] [--here]\n"
	      "  message-unmute (--to NAME | --to-group NAME) [--here]\n"
	      "                (on all your devices, or with --here on this one only: its lines\n"
	      "                come and are counted, and light nothing that notifies; a name two\n"
	      "                share is refused, its key taken; --for 1h, 8h, 30m or 7d, after\n"
	      "                which it is muted no longer)\n"
	      "  message-muted                              (what is muted here, with its key and\n"
	      "                                              until when)\n"
	      "  quiet [--for TIME] [--here]                (do not disturb: everybody quiet on all\n"
	      "                your devices, calls too, or with --here on this one only)\n"
	      "  quiet-off [--here]                         (heard again; in quiet hours, until\n"
	      "                                              they next begin)\n"
	      "  quiet-show                                 (whether it is quiet, till when, the\n"
	      "                                              hours, and who is heard all the same)\n"
	      "  quiet-hours --hours 22:00-07:00 [--days weekdays | weekend | mon,tue]\n"
	      "              [--to NAME | --to-group NAME]  (quiet by itself, from the days said;\n"
	      "                                              with a name, that conversation alone)\n"
	      "  quiet-hours-off [--to NAME | --to-group NAME]\n"
	      "  quiet-through (--to NAME | --to-group NAME)\n"
	      "  quiet-not-through (--to NAME | --to-group NAME)\n"
	      "                (heard though everybody is quiet, or no longer)\n"
	      "  message-pin (--to NAME | --to-group NAME)\n"
	      "  message-unpin (--to NAME | --to-group NAME)\n"
	      "                (kept at the top of a window's list, on all your devices)\n"
	      "  message-pinned                             (what is kept at the top, with its key)\n"
	      "  message-put-away (--to NAME | --to-group NAME)\n"
	      "  message-bring-back (--to NAME | --to-group NAME)\n"
	      "                (out of the list with its lines kept, on all your devices, until\n"
	      "                somebody else says something in it; a muted one stays away)\n"
	      "  message-away                               (what is put away, with its key)\n"
	      "  message-who (--to NAME | --to-group NAME) --id HEX\n"
	      "                (who has read a line of yours, by when where that is known, and\n"
	      "                who reacted to it; of those who do not tell when they read\n"
	      "                nothing is known, and it says of how many)\n"
	      "  message-named                              (the unread group lines that name you, each\n"
	      "                with its id: told though the group is muted, unless message.named\n"
	      "                is off)\n",
	      "  message-typing (--to NAME | --to-group NAME) (tell the contact or the group\n"
	      "                you are typing; say it again every 10 s while you are, unless\n"
	      "                message.typing is off for them; a group of at most 50)\n"
	      "  message-typing-stop (--to NAME | --to-group NAME) (stopped short of sending)\n"
	      "  message-typing-list [--to-group NAME]      (who is typing to you now)\n"
	      "  inbox [--peer NAME] [--offset N] [--ids]  (newest first; --peer: one\n"
	      "                                              conversation; --offset: older;\n"
	      "                                              --ids: each line's id first)\n"
	      "  sticker-import --file PATH [--out PACK]    (the node builds a collection from a\n"
	      "                spec file and the art beside it, and keeps it. With --out, also\n"
	      "                write it to PACK; PACK a directory, the file is named by the\n"
	      "                pack's id, ID.fzs. Any number of paths, or a quoted pattern\n"
	      "                (\"dir/*/pack.txt\"); several with --out need a directory)\n"
	      "  sticker-add --file PACK       (keep a pack file as it is, on this node)\n"
	      "  sticker-send (--to NAME | --to-group NAME) --root HEX --id N [--text WORDS]\n"
	      "                (send a sticker from a collection you have saved, to a peer or a\n"
	      "                group; its description comes from the pack,\n"
	      "                not from you. --text gives a message or name sticker its words,\n"
	      "                which go with this message only)\n"
	      "  notes-import --file PATH [--title NAME]     (one-shot import of a Google Keep\n"
	      "                 note (JSON), a KNotes calendar (VJOURNAL), or a DIRECTORY of\n"
	      "                 either -- a Keep Takeout is one file per note, and its pictures\n"
	      "                 and recordings come with them, under each. They land flat\n"
	      "                 under one node -- neither export has a hierarchy and this will\n"
	      "                 not invent one. A note too long to store is reported, never cut)\n"
	      "  notes-share --id HEX (--to NAME | --to-group NAME) [--backfill]\n"
	      "                 (publish a note and everything under it, read-only. Live: notes\n"
	      "                 added under it later are published too. --to-group sends under\n"
	      "                 the group's own keys, so removing a member stops their\n"
	      "                 access without anything else being done. --backfill also sends\n"
	      "                 it to anyone who JOINS the group later; without it they see\n"
	      "                 only what follows their joining)\n"
	      "  notes-unshare --id HEX (--to NAME | --to-group NAME)\n"
	      "                 (stop sending. Does NOT recall what they already have -- nothing\n"
	      "                 can)\n"
	      "  library-add --root HEX --key HEX [--name N] [--kind K] [--size N]\n"
	      "            [--duration MS]                    (say this host holds a file, and\n"
	      "                 what it is. Calling this IS the claim: nothing verifies it, and\n"
	      "                 other hosts will come here for the bytes)\n",
	      "  library-list [--kind K]                      (every file any of your hosts\n"
	      "                 holds, with how many hold each and whether this one does;\n"
	      "                 with --kind those of that kind alone, audio/ogg, or audio\n"
	      "                 for every audio/ kind)\n"
	      "  library-copies                               (whether every file is on two of your\n"
	      "                 devices or more, and each that is not, with where it is; ends\n"
	      "                 with 1 where there is one)\n"
	      "  library-copies --host MACHINE                (what is on that machine alone, and\n"
	      "                 would be lost with it: a disk that is failing, a laptop sold)\n"
	      "  space [--to NAME | --to-group NAME] [--ids]  (what this host keeps and the room it\n"
	      "                 takes, by kind and by conversation; or one conversation's files,\n"
	      "                 the largest first, and which are on this device alone)\n"
	      "  space-free --to NAME|--to-group NAME --root HEX... [--force]  (let go of files sent\n"
	      "                 there, on this device and no other; they can be fetched again.\n"
	      "                 One no other device of yours has goes only with --force)\n"
	      "  job-list [--host MACHINE]                    (what this host, or another of\n"
	      "                 yours, is busy with that may take long, and how far it is)\n"
	      "  library-show --root HEX                      (one file: what it is, whether this\n"
	      "                 host holds it, and the key of every host that claims it)\n"
	      "  music-list [--root HEX]                      (the music your hosts hold, by\n"
	      "                 album: what each file says of itself, its length, and where\n",
	      "                 it is; one tune alone with --root)\n"
	      "  photo-list                                   (the photographs and a phone's\n"
	      "                 videos, by when taken: size, camera and where, if said)\n"
	      "  library-read-tags                            (read what each held file says\n"
	      "                 of itself, for a library catalogued before that was read)\n"
	      "  library-duplicates                           (the same picture, tune or video\n"
	      "                 held as other bytes: a group a line, how it was found, then\n"
	      "                 each copy's root, the one that trumps first)\n"
	      "  library-play --root HEX [--out PATH] [--offset N]  (play a file: write\n"
	      "                 the part that has arrived, in order, from --offset (default\n"
	      "                 0), stopping where the fetch has got to. Without --out,\n"
	      "                 reports how much is playable and stops. A file still\n"
	      "                 arriving is normal -- run blob-fetch alongside. Stopped\n"
	      "                 at an --offset not yet here, it asks the fetch to bring\n"
	      "                 the file from there next)\n"
	      "  notes-empty-trash                            (start erasing every note you\n"
	      "                 trashed. Each of your other devices must sign off before\n"
	      "                 anything is removed, so this reports what it queued, not what\n"
	      "                 it deleted -- a device that is switched off holds it up, and\n"
	      "                 the note is hidden meanwhile)\n"
	      "  notes-shares                                 (what you publish, and what is\n"
	      "                 published to you, with the --from key each incoming share is\n"
	      "                 read with)\n"
	      "  notes-show --id HEX [--row N] [--from KEY | --from-group CHAT_ID]\n"
	      "                                               (one note in full, including the\n"
	      "                 text, which notes-list does not carry. --from reads a sharer's\n"
	      "                 tree instead of your own; notes-shares prints the key. A note\n"
	      "                 changed on two of your devices apart has a version from each:\n"
	      "                 --row N shows version N, from 0, as notes-list numbers them)\n"
	      "  notes-keep --id HEX --row N                  (that version made the note on\n"
	      "                 every device; the others go to its history)\n"
	      "  notes-labels --id HEX [--labels A,B]         (a note's labels: set them,\n"
	      "                 comma-separated, \\, a comma in one, \\\\ a backslash,\n"
	      "                 \"\" clearing them, then print them)\n"
	      "  notes-edit --id HEX [--row N] [--title T] [--text X] [--trash | --untrash]\n"
	      "                                               (rewrite a note; a field you do\n"
	      "                 not give is KEPT, not cleared, so changing a title cannot lose\n"
	      "                 the body. The note keeps its place in the tree. --row N edits\n"
	      "                 version N of a note with more than one; trashing one names it)\n"
	      "  notes-attach --file PATH [--parent HEX] [--title T]\n"
	      "                                               (put a file into a folder, as a\n"
	      "                 note holding its reference, titled by its name unless --title;\n"
	      "                 a folder shared shares a lasting means to fetch its files)\n"
	      "  notes-file --id HEX [--from KEY | --from-group CHAT_ID] [--fetch]\n"
	      "             [--out PATH]                      (an attachment's file: how much is\n"
	      "                 here; --fetch starts fetching it from whoever holds it or\n"
	      "                 shares it; --out writes it out once it is whole)\n"
	      "  notes-add [--parent HEX] --title T [--text X] [--type note|list|folder]\n"
	      "            [--item TEXT ...]                  (--item makes it a checklist;\n",
	      "                 prefix one with \"[x] \" for an item already done)\n"
	      "                                               (write a note; --parent nests it\n"
	      "                 under another, and its id is printed so you can)\n"
	      "  notes-export-vcard --parent HEX            (the address-book entries in a\n"
	      "                 folder as vCard 4.0 on stdout, for a phone or another\n"
	      "                 address book; an entry not here yet is named on stderr)\n"
	      "  notes-export-ical --parent HEX             (the events in a folder as one\n"
	      "                 iCalendar on stdout, for a calendar application)\n",
	      "  login-list [--for AUDIENCE]                (who may log in to your wifi, or to\n"
	      "                 what AUDIENCE names, what each login carries, and each\n"
	      "                 device with a certificate, its fingerprint first)\n"
	      "  login-add --name WHO [--for AUDIENCE] [--carries WORDS]\n"
	      "                 (let WHO log in, or change what their login carries, as\n"
	      "                 vlan=20; it makes nobody a device or a contact of yours)\n"
	      "  login-remove --name WHO [--for AUDIENCE]   (their last login takes their\n"
	      "                 password and certificates with it)\n"
	      "  login-password --name WHO [--for AUDIENCE] (their password, asked for here or\n"
	      "                 read as one line from a pipe, never an argument; --value new\n"
	      "                 makes one nobody guesses, and prints it once. Refused for\n"
	      "                 one with no login for AUDIENCE, the wifi or the door)\n"
	      "  login-try --name WHO [--for AUDIENCE]      (whether a password lets them in,\n"
	      "                 and why not; 0 when it does, 2 when not, 3\n"
	      "                 when the node is too busy to try)\n"
	      "  login-device-remove --id SHA256            (one device's certificate taken away,\n"
	      "                 a phone lost; the person's others go on)\n",
	      "  rule-add --name WHO | --card FZC1:...  --value nothing|look|use|manage|still-LEVEL\n"
	      "           [--key SUBJECT]\n"
	      "           [--host MACHINE] [--seconds N]\n"
	      "                 (by their card, somebody who is no contact yet: whose a new\n"
	      "                 machine is. They come in as themselves with no password.\n"
	      "                 The same for all your machines at once, or for one\n"
	      "                 of them: who may look at, use or manage everything or one\n"
	      "                 subject there. It adds to what visitor-let gave at each)\n"
	      "  rule-list | rule-remove --id ID\n"
	      "  rule-default [--value allow|deny|none|default]  (where the rules start from:\n"
	      "                 allow, everything but what a rule of nothing takes away;\n"
	      "                 deny, nothing but what a rule gives, and you are given\n"
	      "                 everything first; none, each machine's own settings;\n"
	      "                 default, the build's, which is allow. WHO may be\n"
	      "                 machine:DIGITS or machine:all. A rule of nothing wins but\n"
	      "                 over a still-look, still-use or still-manage, its exception)\n"
	      "  deploy --host USER@MACHINE [--value USER,...]  (a store of this estate's, put\n"
	      "                 over ssh for that user and each named one it becomes by sudo\n"
	      "                 with no password: a fuzznet program installed there later is\n"
	      "                 joined from its start. A user with a store already is left\n"
	      "                 alone; 2 when one was)\n"
	      "  rule-member --value GROUP --name WHO | rule-member-remove --id ID\n"
	      "                 (who is in a group, which a rule names as group:GROUP)\n"
	      "  power-list [--value seen]                  (devices let in or put in charge and\n"
	      "                 rules made, by whom, NEW where this machine's person was not\n"
	      "                 told yet; with seen, they are now)\n"
	      "  rule-why --name WHO [--key SUBJECT]        (what they may do here and the one\n"
	      "                 line that says so; 0 when they may and can come in, else 2)\n",
	      "  visitor-let --name WHO [--value look|change|all]  (somebody who is not one of\n"
	      "                 yours may log in here, to look at what the programs here\n"
	      "                 configure, change it, or do everything; prints the code,\n"
	      "                 name and new password to give them, and opens the door)\n"
	      "  visitor-forbid --name WHO                  (and no longer)\n",
	      "  visit-code                                 (what somebody needs, with a login\n"
	      "                 of yours, to configure this machine from one that is not\n"
	      "                 yours; no secret. The setting visit.audience opens the door,\n"
	      "                 visit.admin and visit.permit.SUBJECT say what they may do;\n"
	      "                 --value new makes another, and those given before are nothing)\n"
	      "  visit-address [--value \"HOST PORT\"|none]   (where that code says this machine\n"
	      "                 is; for one behind a router, the router's address and the UDP\n"
	      "                 port it passes on)\n"
	      "  visitor-list                               (who is logged in here so)\n"
	      "  visitor-out --name WHO                     (put them out)\n"
	      "  visit --code CODE [--name WHO]             (log in at a machine that gave you a\n"
	      "                 login, its password asked for or one line of a pipe; then\n"
	      "                 --at its key or address asks any command of it. Without\n"
	      "                 --name, as yourself, where its owner let in a contact)\n"
	      "  visit --host KEY [--name WHO]              (again where you were let in before,\n"
	      "                 with no code: the name is the one you had there)\n"
	      "  visit-list | visit-leave --host KEY        (where you are logged in; and leave)\n"
	      "  visited-list                               (where you were let in before; the\n"
	      "                 password is never kept)\n"
	      "  visited-name --host KEY [--name TEXT]      (what you call it)\n"
	      "  visited-forget --host KEY                  (no longer remembered)\n",
	      "  notes-export-files [--parent HEX] --out DIR  (everything in a folder, or in\n"
	      "                       the whole notebook, as files in a new directory in DIR)\n"
	      "  notes-export-mbox --parent HEX --out PATH  (the mail in a folder as one mbox,\n"
	      "                 oldest first, for a mail program; written by the host,\n"
	      "                 PATH on its own disk, as notes-part)\n"
	      "  notes-agenda [--duration DAYS] [--ids]     (every event and task from today's\n"
	      "                 midnight for DAYS days, 7 by default, in order, a\n"
	      "                 repeating one each time it falls; --ids puts each\n"
	      "                 note's id and start in seconds first)\n"
	      "  notes-tasks [--kind all]                   (the tasks not done, the dated by their\n"
	      "                 due day, then the undated newest first; all adds the done)\n"
	      "  notes-alarm-put-off --id HEX (--seconds N | --dismiss)\n"
	      "                 (an event's or task's alarms put off N seconds, or\n"
	      "                 dismissed; refused for an item with no alarm)\n"
	      "  notes-skip --id HEX --start SECONDS        (one occurrence of a repeating event\n"
	      "                 left out, by its start as notes-agenda --ids gives it)\n"
	      "  notes-detach --id HEX --start SECONDS      (one occurrence made an event of its\n"
	      "                 own, to be changed alone; prints the new event's id)\n"
	      "  notes-split --id HEX --start SECONDS       (a repeating event ended before that\n"
	      "                 occurrence and a new series made from it, to change it and\n"
	      "                 every later one; prints the new series' id)\n"
	      "  notes-merge --id HEX --from HEX            (two address-book entries for one\n"
	      "                 person made one: --from's fields into --id's, --from trashed)\n"
	      "  notes-people [--ids]                       (the address book: every entry by\n"
	      "                 name, with its email and phone; --ids puts each one's id\n"
	      "                 first, what notes-merge names it by)\n"
	      "  notes-mail [--kind threads] [--ids]        (the mail in every folder, newest\n"
	      "                 first: N unread, F flagged, date, sender, subject; threads:\n"
	      "                 replies indented; --ids puts each one's id first)\n"
	      "  notes-mail-read --id HEX [--kind unread]   (a mail marked read, or unread, on\n"
	      "                 every host of yours)\n"
	      "  notes-part --id HEX --index N --out PATH   (a mail's attachment N, as notes-show\n"
	      "                 numbers them, written out alone and decoded; PATH on the\n"
	      "                 host's own disk, as notes-file --out)\n"
	      "  notes-history --id HEX [--index N]   (a note's earlier versions, numbered, or\n"
	      "                 version N's text)\n"
	      "  notes-restore --id HEX --index N   (that version made the note again)\n",
	      "  notes-list [--parent HEX] [--from KEY | --from-group CHAT_ID]\n"
	      "                                              (notes under one, or the top level.\n"
	      "                 A note the tree cannot reach from the top is shown there anyway\n"
	      "                 and marked, and a note two of your hosts disagree about appears\n"
	      "                 under both and is marked too. --from reads a sharer's tree\n"
	      "                 instead of your own; notes-shares prints the key)\n"
	      "  sticker-list                                (collections you have saved)\n"
	      "  sticker-forget --root HEX                   (stop keeping one; the bytes are\n"
	      "                 untouched and old messages stay viewable)\n"
	      "  clock-show                                  (whether this node's clock is right\n"
	      "                against your other devices', and peers whose clocks disagree\n"
	      "                with this node's by more than a request lives, so that nothing\n"
	      "                gets through between them -- behind or ahead, by how many\n"
	      "                seconds, and when last seen)\n"
	      "  delivery                                    (where each message you have\n"
	      "                sent has got to; anything you sent that is NOT listed has\n"
	      "                been settled and is finished with)\n"
	      "  host-join-request --name NAME [--address ADDR:PORT]\n"
	      "                             (run on a new host; --address is where the\n"
	      "                              approving host reaches this one)\n"
	      "  host-join-approve --request-blob HEX\n"
	      "                    [--address ADDR:PORT]\n"
	      "                             (run on a host of the estate; --address is\n"
	      "                              where the new host reaches this one)\n"
	      "  host-revoke --host MACHINE  (end a host of this estate, whole; the vote reaches\n"
	      "                              your other hosts by itself. MACHINE is a name\n"
	      "                              host-list prints, or its key)\n"
	      "  host-unrevoke --host MACHINE (withdraw it)\n"
	      "  ANY COMMAND --at MACHINE    (asked of another of your machines, by its name or\n"
	      "                              key, through this one; it must have remote.admin on)\n"
	      "  host-lost --host MACHINE [--seconds N | --value none]\n"
	      "                              (lost or stolen: refused on THIS device with every\n"
	      "                              program of its machine, whoever holds the estate; do\n"
	      "                              the same on each of your others. What it did in the\n"
	      "                              last N seconds is undone here, or all it did)\n"
	      "  host-hand-over --host MACHINE\n"
	      "                              (on a device restored from a backup whose original\n"
	      "                              may still run: waits until MACHINE, in charge, holds\n"
	      "                              everything of yours that is here, then says how to\n"
	      "                              take this key out there)\n"
	      "  host-gone --host MACHINE    (it will not turn up: out for ALL your devices, with\n"
	      "                              every program of its machine, and for good. Marked\n"
	      "                              lost here first, what it did since then is undone\n"
	      "                              on each; asked on any one device in charge)\n"
	      "  spare-make                  (one more say in your devices, on paper: printed once\n"
	      "                              and kept on none of them; estate-root-remove takes\n"
	      "                              it back. It takes devices out and puts none in\n"
	      "                              charge: only a backup does that)\n"
	      "  spare-use                   (typed in, a line of input: host-gone here counts\n"
	      "                              twice for ten minutes, which settles two devices\n"
	      "                              that each took the other out)\n"
	      "  spare-list                  (the spares there are, and since when)\n"
	      "  spare-state                 (whether one typed in counts here still, and how long)\n"
	      "  spare-away                  (the one typed in counts no more: once the device\n"
	      "                              that is not yours is out)\n",
	      "  client-add --code PREKEY --file LIST\n"
	      "                              (an app that uses this host and holds nothing: let\n"
	      "                              in to call what the list beside it names, and no\n"
	      "                              more; prints the card it takes with --accept)\n"
	      "  client-list                 (the apps let in here, and what each may call)\n"
	      "  estate-halt                 (a device is in other hands and you do not know which,\n"
	      "                              or cannot take it out yet: nobody has a say in who\n"
	      "                              is in charge, anywhere, until two of your devices --\n"
	      "                              or one and the spare -- take the lost one out)\n"
	      "  estate-halt-end             (take back a halt this device pressed by mistake)\n"
	      "  estate-halted               (whether one stands, and which device pressed it)\n"
	      "  secret-make                 (three words to keep in your head, shown once, and an\n"
	      "                              hour's work begun here; at its end a key in charge\n"
	      "                              that no device keeps, which takes out as a spare does)\n"
	      "  secret-use                  (the three words, a line of input: an hour's work,\n"
	      "                              and then in hand as a typed-in spare is)\n"
	      "  secret-state | secret-stop  (how far the hour is, or what came of it; stop it)\n"
	      "  estate-fallback --host MACHINE (a machine's own key in charge of the estate of\n"
	      "                              machines as a fallback: what it signs alone counts a\n"
	      "                              week later, and never where you answered it)\n"
	      "  estate-k [--value K]        (how many of your devices in charge a change takes;\n"
	      "                              with K, ask for it, which holds once as many as it\n"
	      "                              took before have asked)\n"
	      "  client-remove --host KEY    (an app let go, by its key as client-list prints it:\n"
	      "                              it calls nothing here any more)\n"
	      "  host-found --host MACHINE   (it was found: the mark taken back on this device)\n"
	      "  host-lost-list              (what is marked lost on this device)\n"
	      "  host-ring --host MACHINE [--value stop|insist]\n"
	      "                              (one of your devices made to ring, so that it is\n"
	      "                              found: two minutes, or until it is ended there or by\n"
	      "                              --value stop here; one not reached is asked again\n"
	      "                              for five; insist, from one in charge of your\n"
	      "                              devices, where it refuses this one)\n"
	      "  host-ring-list              (what rings, asked from here or here, and how that\n"
	      "                              stands)\n"
	      "  host-ring-here --value stop|sounds|shown\n"
	      "                              (on the device that rings: ended; or said by a\n"
	      "                              program that plays a sound for `event ring`, or only\n"
	      "                              shows it, every five seconds while it does)\n"
	      "  host-ring-here --value barred|allowed --host MACHINE\n"
	      "                              (that one makes this device ring no more, or may\n"
	      "                              again; one ended by hand is refused ten minutes,\n"
	      "                              an hour if soon asked again, then a day)\n"
	      "  host-invite                 (a code a new device joins by, for ten minutes;\n"
	      "                              this node needs its address set)\n"
	      "  host-invite-confirm --value on|off  (whether a device waits for a word here)\n"
	      "  estate-show                                 (the estate's roots and k, the votes\n"
	      "                held, re-keys, changes staged to revert, and the profile)\n"
	      "  estate-confirm --key TOKEN                  (keep a staged change before its\n"
	      "                deadline; estate-show lists the token)\n"
	      "  estate-succession-confirm --key OLD_KEY     (confirm a re-key)\n"
	      "  estate-root-add --key MACHINE | estate-root-remove --key MACHINE  (a root's\n"
	      "                to do; MACHINE a name host-list prints, or a key)\n"
	      "  estate-quorum --value K                     (votes it takes to revoke a host)\n",
	      "  estate-vote --key MACHINE                   (this host's vote to revoke it;\n"
	      "                at k votes the host's grant goes)\n"
	      "  estate-profile --value NAME                 (switch the profile in force)\n"
	      "  estate-vote-setting --key vote/HOST/KEY --value VALUE  (this host's vote\n"
	      "                for a host's setting too, as estate-show lists it)\n"
	      "  host-invite-waiting         (devices waiting to join by a code)\n"
	      "  host-invite-grant --host KEY | host-invite-refuse --host KEY  (KEY as\n"
	      "                host-invite-waiting prints it)\n"
	      "  host-invite-list            (the codes nobody has used, deployed ones too:\n"
	      "                a name, until when, for which machine, and who waits)\n"
	      "  host-invite-end --id NAME   (one of them ended; its code lets nobody in)\n"
	      "  host-join --code FZI1:...   (run on the new device; one code, nothing to\n"
	      "                              carry back)\n"
	      "  host-join-install --approval-blob HEX\n"
	      "                                               (run on the new host)\n"
	      "  cap-grant --type TYPE --to HOST_PUBKEY_HEX [--duration SECONDS]\n"
	      "                             (a node grants admin alone, and its grants do\n"
	      "                              not expire, so a --duration is refused)\n"
	      "  cap-install --type TYPE --chain-blob HEX\n"
	      "  cap-show\n"
	      "  cap-granted                               (what this host has ISSUED to\n"
	      "                others -- not what they still hold: a grant is handed over\n"
	      "                and the granter never learns whether it was installed)\n"
	      "    TYPE is one of: admin, host-manage, store, relay, send, peer-manage\n"
	      "  host-list                                   (the other hosts of this estate, each by\n"
	      "                the name its own host.name gives it: config-set --key host.name\n"
	      "                --value laptop there names a machine)\n"
	      "  host-address --name NAME --address ADDR:PORT (correct where a sibling is\n"
	      "                reached. The address is local bookkeeping, so this changes no\n"
	      "                authentication)\n"
	      "  host-remove --name NAME                   (unlink one of your hosts: none of\n"
	      "                your hosts sends it anything more, each from when it hears.\n"
	      "                It is NOT revoked -- it can still ask for what its grants\n"
	      "                allow; host-revoke ends that)\n"
	      "  host-link --name NAME                     (link an unlinked host again, on\n"
	      "                every host)\n"
	      "  host-machine-own --host MACHINE [--value on|off]  (a server's host, say: a member\n"
	      "                              of the estate and no device of yours, let only\n"
	      "                              what rules give its machine)\n"
	      "  host-unlink-here --name NAME              (unlink it from THIS host only; a\n"
	      "                way to test. host-link-here links it here again)\n"
	      "  host-link-here --name NAME\n"
	      "  contact-card-show [--name DISPLAY_NAME]\n"
	      "                                               (prints this host's own contact card,\n"
	      "                                                hex and FZC1: text -- share it with anyone\n"
	      "                                                who should be able to peer-request you)\n"
	      "  picture-set --file PATH                      (your picture, a JPEG or a PNG of at most\n"
	      "                48 KiB, on all your devices, and shown to your contacts; one that\n"
	      "                says where it was taken is refused)\n"
	      "  picture-clear                                (taken away again, everywhere)\n"
	      "  picture-get [--name NAME | --group NAME] --out PATH\n"
	      "                                               (yours, a contact's or a group's, into\n"
	      "                a file; theirs is not looked into here)\n"
	      "  picture-list                                 (whose pictures are here)\n"
	      "  name-set --name NAME                         (what you call yourself: read by everybody\n"
	      "                in a group with you who has you as no contact, and put in the card\n"
	      "                and the requests you send)\n"
	      "  name-clear                                   (taken away again, everywhere)\n"
	      "  name-list                                    (yours, and those of the people in\n"
	      "                your groups: each is their own word, and may be anything)\n",
	      "  peer-request --card FZC1:...|HEX --name LOCAL_NAME\n"
	      "                [--propose-name NAME]\n"
	      "                                               (adopt a contact card, add its issuer\n"
	      "                                                as LOCAL_NAME immediately, and send\n"
	      "                                                them a pairing request)\n"
	      "  group-ask-contact --group NAME --peer KEY --name LOCAL_NAME\n"
	      "                [--propose-name NAME]\n"
	      "                                               (ask somebody in the group who is no\n"
	      "                contact to be one, called LOCAL_NAME here; NAME is what they read\n"
	      "                you as. group-show prints each member's key)\n"
	      "  group-code --group NAME [--duration DAYS]   (the code that lets whoever has it into the\n"
	      "                group, while this device is on; with DAYS, 1 to 90, or where none is\n"
	      "                open, a new one, and the one before lets nobody in)\n"
	      "  group-code-end --group NAME                 (taken back: nobody more comes in by it)\n"
	      "  group-join --code FZG1:... [--propose-name NAME]\n"
	      "                                               (ask to come into the group a code is of;\n"
	      "                NAME is what the people in it read you as)\n"
	      "  group-join-check --code FZG1:...            (whose group it is, and nothing asked)\n"
	      "  group-join-list                             (the groups asked to join, and how it goes)\n"
	      "  group-join-end --group ID                   (ask no more; ID as group-join-list has it)\n"
	      "  peer-request-list                           (pending incoming requests)\n"
	      "  peer-request-approve --host KEY|NAME --name LOCAL_NAME\n"
	      "  peer-request-reject --host KEY|NAME     (a request by its host's key, or the\n"
	      "                name it proposes, as peer-request-list prints them)\n"
	      "  config-status --key KEY                    (which of your hosts have applied\n"
	      "                a synced setting; \"accepted locally\" is not \"applied there\")\n"
	      "  lan-discover                               (probe this network for hosts you\n",
	      "                already know, and show which have answered. Link-local only:\n"
	      "                it finds nothing beyond your own segment, by design)\n"
	      "  addr-observe                               (ask every registered peer what\n"
	      "                address it sees this host at, and show what they have said.\n"
	      "                Answers arrive over UDP, so run it again after a moment)\n"
	      "  transfer-list                              (what is moving, to whom, under\n"
	      "                which subsystem, and how fast. Totals survive a restart;\n"
	      "                rates start again from zero, having no interval yet)\n"
	      "  location-status                            (whether this host is actually\n"
	      "                sampling its position -- which is not the same question as\n"
	      "                what location.enabled says)\n"
	      "  link-status                                (what each address has cost to\n"
	      "                reach: measured latency, how many probes were answered, what\n"
	      "                the far end declared, and the budget spent against it)\n"
	      "  file-send (--to NAME | --to-group NAME) --file PATH [--text WORDS] [--whole]\n"
	      "                (send a file to one peer or a group, with words or without:\n"
	      "                 stored private,\n"
	      "                 named in an ordinary message, granted to whoever receives it;\n"
	      "                 where it was taken left out, and a photograph past 2560\n"
	      "                 pixels drawn smaller unless --whole)\n"
	      "  file-save --ref TEXT --out PATH             (fetch what a reference names\n"
	      "                and write it out -- deliberately an act, not automatic)\n"
	      "  blob-add --file PATH [--private]            (store a file as a content-addressed\n"
	      "                blob; prints the reference. Public by default, which dedups\n"
	      "                identical content across users -- --private does not)\n"
	      "  blob-status --root HEX                     (how much of a blob this host holds)\n"
	      "  blob-share --root HEX (--to NAME | --to-group NAME | --public)\n"
	      "  blob-unshare --root HEX (--to NAME | --to-group NAME | --public)\n"
	      "                                               (let a contact, a group or every\n"
	      "                 contact fetch a stored file from this host, or no longer)\n"
	      "  blob-remove --root HEX                     (delete this host's copy of a blob;\n"
	      "                other hosts' copies stay and it can be fetched again from\n"
	      "                one; held nowhere else, it leaves the library, and that\n"
	      "                takes --force. Refused while a transfer of it runs)\n"
	      "  blob-scrub --root HEX                      (re-verify what this host holds of a\n"
	      "                blob and drop anything that rotted; exits 1 if anything did)\n"
	      "  blob-fetch --root HEX                      (start pulling a blob from whoever\n"
	      "                holds it; returns once started, not once finished -- watch\n"
	      "                blob-status)\n"
	      "  blob-export --root HEX --out PATH [--key HEX]  (write a complete blob back out;\n"
	      "                --key only for a blob someone else shared with you)\n"
	      "  log-show                                    (this host's own recent operational\n"
	      "                                                log, most-recent-first)\n",
	      "  call --to NAME[,NAME...]|@GROUP [--kind audio|video|both]\n"
	      "                                               (ring a contact, or several, or\n"
	      "                 everyone in a group as the group's call; prints the call's\n"
	      "                 id. The media is the client's: this rings, answers and hangs\n"
	      "                 up, and carries no sound)\n"
	      "  call-answer --id ID | call-decline --id ID | call-hangup --id ID\n"
	      "  call-list                                   (every live call: its id, whether it\n"
	      "                 rings in, rings out or is up, what it carries, with\n"
	      "                 whom where the node says and they are a contact, the\n"
	      "                 group whose call it is, and who else a call of several\n"
	      "                 rings: `also rung: bo and cy`)\n"
	      "  call-history [--peer NAME|@GROUP]           (that contact's or group's past\n"
	      "                 calls, newest first, kept on every device of yours: when, and as the\n"
	      "                 window says it -- \"Missed call from NAME\", \"You called\n"
	      "                 NAME, 1:05\", a group's \"cy called everyone in GROUP,\n"
	      "                 2:05\"; without --peer everybody's, in one list)\n",
	      "  call-watch                                  (prints `ring ID audio|video [NAME]` when a\n"
	      "                 call starts ringing for this user, and after it `also NAME...\n"
	      "                 [+N]` where a call of several rings others too, N those\n"
	      "                 who are no contact, and `ringing ID also NAME... [+N]`,\n"
	      "                 the whole of them again, where who else it rings changes\n"
	      "                 after; `missed ID REASON [NAME]`\n"
	      "                 when one stopped unanswered, `over ID` after it and when\n"
	      "                 one stops ringing here for any other reason -- answered\n"
	      "                 or turned away here or on another device -- `quiet` when\n"
	      "                 none rings any more; a group's call says `NAME in GROUP`;\n"
	      "                 `hushed ID` after `ring` where who calls is kept quiet\n"
	      "                 here, `aloud ID` where that ends while it rings;\n"
	      "                 every name\n"
	      "                 in double quotes where it holds a space, is `also` or\n"
	      "                 begins with `+` (`\"Bo in Town\" in Cabin`), a `\"` or\n"
	      "                 `\\` in it after a `\\`; for a phone's service while its\n"
	      "                 app is gone)\n"
	      "  group-create --group NAME                   (a group is its own principal --\n"
	      "                                                you become its creator/admin)\n"
	      "  group-add-member --group NAME --peer PEER_NAME\n"
	      "                                               (creator-only; PEER_NAME must already\n"
	      "                                                be a contact, added via the\n"
	      "                                                contact-card/pairing-request flow)\n"
	      "  group-remove-member --group NAME --peer PEER_NAME\n"
	      "                                               (creator-only)\n"
	      "  group-add-admin --group NAME --peer PEER_NAME\n"
	      "  group-remove-admin --group NAME --peer PEER_NAME\n"
	      "                                               (make a member one of the\n"
	      "                 group's admins, who may change who is in it, or no longer;\n"
	      "                 an admin's to ask)\n"
	      "  group-hosts --group NAME                    (the devices the group reaches, and\n"
	      "                 which their own person took out; sec 2052)\n"
	      "  group-host-out --group NAME --host KEY      (take a device out of the group in\n"
	      "                 one act -- one its person took out reads on until then;\n"
	      "                 KEY whole or its first 8 or more hex. An admin's, or its\n"
	      "                 own person's)\n"
	      "  group-host-in --group NAME --host KEY       (let a device taken out back)\n"
	      "  group-show --group NAME                     (this host's local copy of the roster)\n"
	      "  group-list                                  (every group this host knows about)\n"
	      "  group-rename --group NAME --name NEW_NAME   (its name for everyone in it;\n"
	      "                                                an admin's)\n"
	      "  group-picture-set --group NAME --file PATH  (its picture for everyone in it, as\n"
	      "                                                picture-set takes one; an admin's)\n"
	      "  group-picture-clear --group NAME            (taken away again)\n"
	      "  group-earlier --group NAME --earlier on|off (whether a member added later gets\n"
	      "                what retention still holds, earlier messages and files alike)\n"
	      "  retention-list\n"
	      "  retention-add --rule RULE [--estate] [--force] | retention-remove --rule RULE\n"
	      "                [--estate]  (how much this node, or with --estate every host,\n"
	      "                keeps, by age, size or count: `keep * age 90d`, `prune messages\n"
	      "                size 1G`; every prune applies, any keep protects what it covers;\n"
	      "                a rule past the estate's bounds is refused unless --force)\n"
	      "  rule-weigh --rule RULE [--estate]  (what a retention rule would store and move\n"
	      "                before it is added, nothing changed; 2 when it is too heavy; and\n"
	      "                `library/keep music`, what that setting would fetch here)\n",
	      "  rule-budget                                (each rule counted here against what\n"
	      "                one rule may cost a day: ok, heavy or suspended; 2 when any is not ok)\n"
	      "  rule-evaluate [--estate]                   (every retention rule in force weighed,\n"
	      "                beside the load it made the last day, heaviest first; with --estate\n"
	      "                its load summed over every host, and on how many it is heavy)\n"
	      "  rule-suspend --rule ID | rule-resume --rule ID  (a rule too heavy stopped on\n"
	      "                every host -- it asks and serves nothing new, keeps what it holds --\n"
	      "                and let run again. ID as rule-budget names it)\n"
	      "  rule-keep --rule ID | rule-unkeep --rule ID  (a rule its load never suspends,\n"
	      "                and back)\n"
	      "  object-add --name N [--value \"on off\"]    (a named object, an estate's: the\n"
	      "                words it may hold, or any word)\n",
	      "  hostup-hold --host H --name TAG --seconds S [--start EPOCH] [--every S]\n"
	      "                (machine H is needed: woken by the estate, kept up for S seconds,\n"
	      "                again each --every; H is self, a host's name or its key)\n"
	      "  hostup-release --host H --name TAG [--key HOLDER] | hostup-get --host H\n"
	      "  hostup-list                                 (every hold, standing or not)\n"
	      "  hostup-on --host H | hostup-off --host H   (turned on, H is woken if off and\n"
	      "                stays on, as one a person switched on does; turned off, it\n"
	      "                is off now unless held, and hostup rules it again; exits 0)\n"
	      "  hostup-run --host H --name TAG [--seconds WAIT] -- COMMAND [ARG...]\n"
	      "                (hold H, wait up to WAIT s (900) for it to answer, run COMMAND\n"
	      "                while holding it, let it go; exits with COMMAND's status)\n"
	      "  task-add --name N -- WORD=VALUE...\n"
	      "                (work any of your hosts could do, done once: by the best of them,\n"
	      "                and by the next one where that fails. The words, all nine:\n"
	      "                do=OPERATION       what it is; hosts where task-run offers it may\n"
	      "                needs=A,B | nothing  what a host must have: free>=100, free<=9,\n"
	      "                                   system=linux, power!=battery, or a fact's name;\n"
	      "                                   fact-list says what is so of each host. Looked\n"
	      "                                   at only as a turn begins\n"
	      "                best=A,B | any     which is best, the first deciding first:\n"
	      "                                   most:free, least:memory, is:power=mains\n"
	      "                wake=5m | no       how long to wait for a better host that is off,\n"
	      "                                   which is woken for it\n"
	      "                until=2h | never   begun no later than this, or not at all\n"
	      "                next=1m            how long the next host waits for the one before\n"
	      "                alive=5m           silent this long, a host has failed\n"
	      "                longest=6h         a turn longer than this has failed\n"
	      "                twice=harmless | harmful   where two hosts at once would do harm,\n"
	      "                                   most of up to five must first agree on one\n"
	      "                and if wanted: with=ARGUMENT (each one more for the command),\n"
	      "                every=1d, steps of 24 hours, so an hour later in summer;\n"
	      "                from=02:00, the next one there is, 2027-01-05T02:00, or ms since\n"
	      "                1970. At night: from=02:00 every=1d until=4h.\n"
	      "                Or after=TASK: once each time TASK has been done)\n"
	      "  task-plan --name N [-- WORD=VALUE...]\n"
	      "                (who would do it, in which order, and why the others may not:\n"
	      "                these words before they are stated, or the task as it stands)\n",
	      "  task-list [--name N]                        (every task, who is at it, how it went)\n"
	      "  task-state --name N                         (for a script: done, waiting, open,\n"
	      "                claimed, working, wrong or late, then host=KEY since=SECONDS and\n"
	      "                more. Exits 0 for done, 3 for not yet, 4 for wrong or late, 1 where\n"
	      "                there is none or the node does not answer)\n"
	      "  task-again --name N [-- unless=under-way]   (do it once more, ending the turn\n"
	      "                somebody is at; or only where nobody is and it is not due)\n"
	      "  task-drop --name N                          (forget it)\n"
	      "  task-run --name OPERATION -- COMMAND [ARG...]\n"
	      "                (this host does OPERATION: COMMAND is run for each turn it gets,\n"
	      "                the task's with= words after its own, by no shell. It exits 0 for\n"
	      "                done, 75 for not now, 64 or 65 for never and nowhere (with every=,\n"
	      "                until the next time it is due), anything else for not here: the\n"
	      "                next host then has it. Its last line is kept. One that forks and\n"
	      "                ends is done as it ends, whatever it left running. It is stopped\n"
	      "                where the turn is over. Runs until stopped)\n"
	      "  fact-list [--name FACT]                     (what is so of each host; FACT alone:\n"
	      "                a line a host, its key and the value)\n"
	      "  fact-set --name SOURCE [-- NAME=VALUE...]\n"
	      "                (what is so of this host, for a task's needs and best; none takes\n"
	      "                back what SOURCE said)\n"
	      "  alarm-list                                  (what is wrong on each machine)\n"
	      "  alarm-seen --host HEX --subject S | alarm-clear --subject S\n"
	      "  alarm-raise --subject S --kind critical|error|warning|note --text T\n"
	      "                (a script's own alarm, which its own check clears)\n"
	      "  named-add --name N --file /PATH | named-remove --name N | named-list\n"
	      "                (a file published under a name; a host lands it where its\n"
	      "                setting named.N says, by rename, its sha256 beside it)\n",
	      "  object-set --name N --value V | object-get --name N | object-remove --name N\n"
	      "  object-list                                 (every object, its value and when)\n"
	      "  object-watch --name N                      (its value now, then a line each\n"
	      "                                             time it changes, until killed)\n"
	      "  fork-list                                   (what your hosts decided apart: each\n"
	      "                side of a subject, one standing until it is decided again)\n"
	      "  fork-settle --subject S --value V           (decide it again, which closes it)\n"
	      "  group-delete --group NAME                   (leave the group: its name and shares\n"
	      "                                                are forgotten here)\n"
	      "  group-send --group NAME|ID --text TEXT      (live message, delivered to every\n"
	      "                                                current member; ID 64 hex; @NAME in\n"
	      "                                                it names a member, who is told)\n"
	      "  group-lines --group NAME|ID [--offset N]    (the group's lines, each with its id,\n"
	      "                                                newest 100 first, from N)\n"
	      "  group-history-show --group NAME --peer PEER_NAME\n"
	      "                                               (this host's local view of one\n"
	      "                                                member's messages, most-recent-first)\n",
};

static void usage_list(FILE *out, const char *prog) {
	(void)prog;
	for (size_t i = 0; i < sizeof usage_pieces / sizeof usage_pieces[0]; i++) fputs(usage_pieces[i], out);
}


/*
 * ONE COMMAND'S LINES, sec 1982: a mistake is answered with what was wrong
 * and the lines of the command it was made in, `VERB --help` and `help VERB`
 * give those lines alone, and only `help` and `--help` the whole list. The
 * usage above stays the one record of the commands: an ENTRY is a line
 * opening with two spaces and a command, and the lines under it opening with
 * more; the commands it is about are its first word and each word after a
 * " | " on its first line. So a command added with its lines is known here
 * without a second list to keep.
 */
static char *usage_text(void) {
	static char *text;
	if (text) return text;
	size_t n = g_face->usage ? strlen(g_face->usage) : 0;
	for (size_t i = 0; i < sizeof usage_pieces / sizeof usage_pieces[0]; i++) n += strlen(usage_pieces[i]);
	if (!(text = malloc(n + 1))) return NULL;
	text[0] = '\0';
	for (size_t i = 0; i < sizeof usage_pieces / sizeof usage_pieces[0]; i++) strcat(text, usage_pieces[i]);
	if (g_face->usage) strcat(text, g_face->usage);
	return text;
}

/* The entry from `p`, a line opening "  x": its length, lines under it too. */
static size_t entry_length(const char *p) {
	const char *e = p;
	do {
		const char *nl = strchr(e, '\n');
		e = nl ? nl + 1 : e + strlen(e);
	} while (strncmp(e, "   ", 3) == 0);
	return (size_t)(e - p);
}

static int is_word_char(char ch) { return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-'; }

/* Whether the entry at `p` is about `verb`: its first word, or one after a
 * " | " on its first line. */
static int entry_names(const char *p, const char *verb) {
	const size_t n = strlen(verb);
	const char *eol = strchr(p, '\n');
	if (!eol) eol = p + strlen(p);
	for (const char *w = p + 2; w && w < eol;) {
		if (strncmp(w, verb, n) == 0 && !is_word_char(w[n])) return 1;
		const char *bar = strstr(w, " | ");
		w = bar && bar < eol ? bar + 3 : NULL;
	}
	return 0;
}

/* Each entry, as `each(ctx, entry, length)`. */
static void entries_each(void (*each)(void *ctx, const char *entry, size_t len), void *ctx) {
	const char *t = usage_text();
	for (const char *p = t; p && *p;) {
		if (p[0] == ' ' && p[1] == ' ' && p[2] >= 'a' && p[2] <= 'z') {
			const size_t len = entry_length(p);
			each(ctx, p, len);
			p += len;
			continue;
		}
		const char *nl = strchr(p, '\n');
		p = nl ? nl + 1 : p + strlen(p);
	}
}

struct verb_lines {
	const char *verb;
	FILE *out;
	size_t found;
};

static void verb_line(void *ctx, const char *entry, size_t len) {
	struct verb_lines *v = ctx;
	if (!entry_names(entry, v->verb)) return;
	if (v->out) fwrite(entry, 1, len, v->out);
	v->found++;
}

/* The lines of `verb` to `out` (NULL: none written); how many entries. */
static size_t verb_help(FILE *out, const char *verb) {
	struct verb_lines v = { verb, out, 0 };
	entries_each(verb_line, &v);
	return v.found;
}

/* The edits from `a` to `b`, one letter put in, taken out or changed each. */
static size_t edit_distance(const char *a, const char *b) {
	size_t row[64], la = strlen(a), lb = strlen(b);
	if (lb >= sizeof row / sizeof row[0] || la >= 64) return 64;
	for (size_t j = 0; j <= lb; j++) row[j] = j;
	for (size_t i = 1; i <= la; i++) {
		size_t diag = row[0];
		row[0] = i;
		for (size_t j = 1; j <= lb; j++) {
			const size_t up = row[j];
			size_t best = diag + (a[i - 1] != b[j - 1]);
			if (up + 1 < best) best = up + 1;
			if (row[j - 1] + 1 < best) best = row[j - 1] + 1;
			row[j] = best;
			diag = up;
		}
	}
	return row[lb];
}

/* A NEAR GUESS: names close to what was typed, by few edits, or that open
 * with what was typed less its last letter (peer-requests: peer-request,
 * peer-request-list ...). Up to four, said as "did you mean A, B?". */
struct guess {
	const char *typed;
	char said[4][48];
	size_t dist[4], n;
};

static void guess_offer(struct guess *g, const char *name, size_t len) {
	char word[48];
	if (len == 0 || len >= sizeof word) return;
	memcpy(word, name, len);
	word[len] = '\0';
	for (size_t i = 0; i < g->n; i++)
		if (strcmp(g->said[i], word) == 0) return;
	const size_t typed = strlen(g->typed);
	size_t d = edit_distance(g->typed, word);
	const size_t near = typed > 8 ? 3 : 2;
	if (d > near) {
		if (typed < 4 || strncmp(word, g->typed, typed - 1) != 0) return;
		d = near + 1;
	}
	size_t at = g->n;
	while (at > 0 && g->dist[at - 1] > d) at--;
	if (at >= 4) return;
	const size_t last = g->n < 4 ? g->n : 3;
	for (size_t i = last; i > at; i--) {
		memcpy(g->said[i], g->said[i - 1], sizeof g->said[i]);
		g->dist[i] = g->dist[i - 1];
	}
	memcpy(g->said[at], word, len + 1);
	g->dist[at] = d;
	if (g->n < 4) g->n++;
}

static void guess_say(const struct guess *g) {
	if (!g->n) return;
	fputs("; did you mean ", stderr);
	for (size_t i = 0; i < g->n; i++) fprintf(stderr, "%s%s", i ? ", " : "", g->said[i]);
	fputs("?", stderr);
}

static void verb_guess(void *ctx, const char *entry, size_t len) {
	(void)len;
	const char *eol = strchr(entry, '\n');
	for (const char *w = entry + 2; w && (!eol || w < eol);) {
		size_t n = 0;
		while (is_word_char(w[n])) n++;
		guess_offer(ctx, w, n);
		const char *bar = strstr(w, " | ");
		w = bar && (!eol || bar < eol) ? bar + 3 : NULL;
	}
}

/* Whether `verb` is a command this program has lines for. */
static int verb_known(const char *verb) { return verb_help(NULL, verb) > 0; }

/* NO SUCH COMMAND, said with a near guess and where the list is; 2. */
static int no_command(const char *verb) {
	struct guess g = { .typed = verb };
	entries_each(verb_guess, &g);
	fprintf(stderr, "%s: no command %s", g_face->name, verb);
	guess_say(&g);
	fprintf(stderr, "\n`%s help` lists every command\n", g_face->name);
	return 2;
}

/* The options `verb`'s lines name, offered to a guess. */
struct flag_guess {
	const char *verb;
	struct guess *g;
};

static void flag_guess_entry(void *ctx, const char *entry, size_t len) {
	struct flag_guess *f = ctx;
	if (f->verb && !entry_names(entry, f->verb)) return;
	for (const char *p = entry; (p = strstr(p, "--")) != NULL && p < entry + len;) {
		size_t n = 2;
		while (is_word_char(p[n])) n++;
		if (n > 2) guess_offer(f->g, p, n);
		p += n;
	}
}

/* A COMMAND WRITTEN OTHERWISE THAN ITS LINES: what was wrong, said by the
 * caller, then the command's lines; 2. */
static int verb_misused(const char *verb) {
	fputs("usage:\n", stderr);
	if (!verb_help(stderr, verb)) fprintf(stderr, "`%s help` lists every command\n", g_face->name);
	return 2;
}

/* AN OPTION NOT TAKEN, with the nearest the command names, or any other. */
static int option_unknown(const char *verb, const char *flag) {
	struct guess g = { .typed = flag };
	struct flag_guess f = { verb, &g };
	entries_each(flag_guess_entry, &f);
	if (!g.n) {
		f.verb = NULL;
		entries_each(flag_guess_entry, &f);
	}
	/* ONE ITS LINES NAME, which this parse does not know -- a face's own,
	 * handed on for being written otherwise: said so, not guessed at. */
	if (g.n && g.dist[0] == 0 && f.verb) {
		fprintf(stderr, "%s: %s %s was not written as its lines say\n", g_face->name, verb, flag);
		return verb_misused(verb);
	}
	fprintf(stderr, "%s: %s does not take %s", g_face->name, verb, flag);
	guess_say(&g);
	fputs("\n", stderr);
	return verb_misused(verb);
}

static void print_hex(const uint8_t *data, size_t len) {
	for (size_t i = 0; i < len; i++) printf("%02x", data[i]);
}

/*
 * A host name is validated loosely -- general UTF-8 -- but a SIBLING name is
 * ASCII [a-zA-Z0-9_], because it becomes a storage-key suffix. So a host may
 * legitimately be called "my-laptop" and then never be registerable as
 * anyone's sibling, which by the note printed after linking means a
 * capability revocation can never reach it.
 *
 * Warned rather than refused: permitting general UTF-8 host names is a
 * deliberate decision and not one to overturn in passing. But the user is
 * choosing the name right now, when changing it costs nothing, and the
 * alternative is discovering it after a link that silently half-worked.
 */
static void warn_if_unusable_as_sibling(const char *name) {
	if (fzn_rpc_is_valid_peer_name(name, strlen(name))) return;
	say(
	        "warning: \"%s\" cannot be used as a sibling name (only letters, digits and "
	        "underscore), so other hosts of yours will not be able to register this one -- and "
	        "capability revocations will not reach it. Rename it now, or accept that it must be "
	        "linked by hand under a different name.\n",
	        name);
}

static int hex_decode(const char *hex, uint8_t *out, size_t out_len) {
	return fzn_hex_decode(hex, out, out_len);
}

/* Like hex_decode, but for blobs whose exact length varies (host_name is
 * embedded and length-prefixed) -- returns the actual decoded byte count
 * rather than requiring the caller to already know it. */
static int hex_decode_var(const char *hex, uint8_t *out, size_t out_cap, size_t *out_len) {
	return fzn_hex_decode_var(hex, out, out_cap, out_len);
}

/* A blob as hex, and as the text it is where it is text -- a node's
 * contact card is `FZC1:` and base32 (sec 617), which another
 * person pastes. Base58 and its checksummed form went 2026-11-12: they were
 * fzpd's binary blobs' print forms. */
static void print_blob(const char *label, const uint8_t *data, size_t len, int is_text) {
	printf("%s (hex):\n", label);
	print_hex(data, len);
	/* Its own line, ended here: what a command prints next follows it, and
	 * a reader takes the hex as a whole line (the Base58 block that used to
	 * follow was what ended it). */
	printf("\n");
	if (is_text) printf("%s (text):\n%.*s\n", label, (int)len, (const char *)data);
}

/*
 * A whole decimal number from 0 to `max` (fuzzypickles sec 136), or -1.
 *
 * strtoull alone coerces instead of refusing: it takes "-1" as 2^64 - 1, stops
 * at the first non-digit so "12MB" is 12, and turns "abc" into 0 when the end
 * pointer is not read. Each of those reached a request as a number nobody
 * typed -- a sticker id past 65535 became a different sticker once narrowed.
 * So a sign, a space, trailing text, an empty string and an overflow are all
 * refused here, and the range is the field's own.
 */
static int parse_count(const char *s, unsigned long long max, unsigned long long *out) {
	if (!s || s[0] < '0' || s[0] > '9') return -1;
	char *end = NULL;
	errno = 0;
	unsigned long long v = strtoull(s, &end, 10);
	if (errno != 0 || !end || *end != '\0' || v > max) return -1;
	*out = v;
	return 0;
}

/* Degrees, as a person writes them ("59.3293", "-18.07"), into 1e-7
 * degrees exactly -- no floating point, so what was typed is what is
 * recorded. More than seven places, a missing whole part, trailing text and
 * a value past `max_e7` are refused. */
static int parse_degrees_e7(const char *s, int64_t max_e7, int32_t *out) {
	if (!s) return -1;
	int neg = 0;
	if (*s == '-') neg = 1, s++;
	if (*s < '0' || *s > '9') return -1;
	int64_t whole = 0;
	while (*s >= '0' && *s <= '9') {
		whole = whole * 10 + (*s++ - '0');
		if (whole > 180) return -1;
	}
	int64_t frac = 0;
	int places = 0;
	if (*s == '.') {
		s++;
		while (*s >= '0' && *s <= '9') {
			if (++places > 7) return -1;
			frac = frac * 10 + (*s++ - '0');
		}
		if (places == 0) return -1;
	}
	if (*s != '\0') return -1;
	for (; places < 7; places++) frac *= 10;
	const int64_t v = whole * 10000000 + frac;
	if (v > max_e7) return -1;
	*out = (int32_t)(neg ? -v : v);
	return 0;
}

/*
 * Text somebody else wrote, made safe to print (fzn_rpc_tty_escape), for the
 * fields that are refused at parse only when they carry a C0 control: names
 * and addresses from pairing requests, cards, groups, siblings and file
 * references. Those checks let the C1 controls through, and xterm acts on a
 * C1 CSI received as UTF-8 (fuzzypickles sec 139). Every field here is at most
 * 64 bytes, so the buffer holds any of them escaped.
 */
typedef struct {
	char s[2 * 64 + 1];
} cli_safe_t;
static const char *cli_safe(const char *text, cli_safe_t *buf) {
	return fzn_rpc_tty_escape(text, strlen(text), buf->s, sizeof buf->s);
}

static int parse_cap_type(const char *s, fzn_rpc_capability_type_t *out) {
	if (strcmp(s, "admin") == 0) {
		*out = FZN_RPC_CAP_ADMIN;
	} else if (strcmp(s, "host-manage") == 0) {
		*out = FZN_RPC_CAP_HOST_MANAGE;
	} else if (strcmp(s, "store") == 0) {
		*out = FZN_RPC_CAP_STORE;
	} else if (strcmp(s, "relay") == 0) {
		*out = FZN_RPC_CAP_RELAY;
	} else if (strcmp(s, "send") == 0) {
		*out = FZN_RPC_CAP_SEND;
	} else if (strcmp(s, "peer-manage") == 0) {
		*out = FZN_RPC_CAP_PEER_MANAGE;
	} else {
		return -1;
	}
	return 0;
}

/* ONE FORM OF TIME, sec 1983: UTC to the second with its Z, as inbox and
 * status give it, wherever a listing says when -- an alarm, a hold, a
 * spare, a version, an invite, a rule. Seconds since 1970 read as nothing
 * to a person, and a local time without its zone is a different hour on
 * the machine that reads it. "unknown" for 0, which a node sends for no
 * time kept. */
static const char *utc_words(uint64_t unix_time, char out[24]) {
	time_t t = (time_t)unix_time;
	struct tm tm_buf;
	if (unix_time == 0 || !fzn_rpc_gmtime(&t, &tm_buf) || !strftime(out, 24, "%Y-%m-%dT%H:%M:%SZ", &tm_buf))
		snprintf(out, 24, "unknown");
	return out;
}

static void print_timestamp(uint64_t unix_time) {
	/* 0 is what a node sends for what it keeps no time of (fuzzypickles sec 284); 1970
	 * would be a claim. */
	if (unix_time == 0) {
		printf("unknown");
		return;
	}
	time_t t = (time_t)unix_time;
	struct tm tm_buf;
	fzn_rpc_gmtime(&t, &tm_buf);
	char buf[32];
	strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
	printf("%s (%llu)", buf, (unsigned long long)unix_time);
}

/* "<iso8601 of stime>", with " +Ns"/" -Ns" (rtime - stime) appended only
 * when the gap exceeds 1 second -- clock skew and network delay are
 * indistinguishable from here, this is informational, not a security
 * signal. */
static void print_inbox_timestamp(uint64_t stime, uint64_t rtime) {
	time_t t = (time_t)stime;
	struct tm tm_buf;
	fzn_rpc_gmtime(&t, &tm_buf);
	char buf[32];
	strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
	printf("%s", buf);
	long long diff = (long long)rtime - (long long)stime;
	if (diff > 1 || diff < -1) {
		printf(" %+llds", diff);
	}
}

/*
 * One-shot import of a Keep or KNotes export (fuzzypickles sec 22).
 *
 * THE NODE READS THE EXPORT (sec 440's `add import`, its
 * notes/import.c) and recognises a note already here by its own rule. Here
 * the files are only told apart by their first bytes, to name the folder and
 * to say when there is nothing to import. Until 2026-11-09 they were parsed
 * here as well, with this tree's own copy: fuzznet's imports checklists and
 * labels, which that copy refused and dropped.
 *
 * NEITHER SOURCE HAS A HIERARCHY, so this does not invent one: the notes land
 * flat under a single node named for the import, and the user moves them
 * afterwards. Guessing folders from Keep's labels would produce a structure
 * they never made, once, irreversibly, at the moment they had the least
 * context -- and a note may carry several labels, so there is not even a
 * defensible guess to make.
 *
 * A DIRECTORY IS THE ORDINARY SHAPE OF A KEEP EXPORT, so `--file` takes one.
 * Takeout writes `Takeout/Keep/<title>.json`, one file per note, alongside an
 * HTML rendering of each and any attachments; pointing this at a single JSON
 * file imports a single note, which is almost never what somebody has.
 *
 * ONLY `.json` AND `.ics` ARE READ, and what is not one of those is not
 * counted as a loss -- a Takeout has one `.html` per note, and reporting
 * "412 files skipped" after importing 412 notes would be noise that hides the
 * refusals that matter. A file that DOES look like an export and could not be
 * read is counted, because that one is a note that did not come across.
 */

/* An absolute bound on the directory scan, so a wrong `--file` cannot walk
 * something enormous. Set by what a person might hold (the holder, 2026-11-06:
 * notes in the hundreds of thousands). */
#define IMPORT_DIR_SCAN_MAX 4000000

enum { IMPORT_UNREADABLE = -1, IMPORT_UNKNOWN = 0, IMPORT_KEEP = 1, IMPORT_KNOTES = 2, IMPORT_VCARD = 3, IMPORT_CALENDAR = 4, IMPORT_MAIL = 5, IMPORT_TEXT = 6 };

/*
 * What one export file is, from its first bytes: the node reads and imports
 * it (fuzznet's notes/import.c), so this only names the folder and tells an
 * export from the rest of a Takeout. By content, not by name -- an export
 * renamed off a phone is common.
 */
static int sniff_one_file(const char *path) {
	char head[4097];
	FILE *f = fopen(path, "rb");
	if (!f) return IMPORT_UNREADABLE;
	const size_t len = fread(head, 1, sizeof head - 1, f);
	const int failed = ferror(f);
	fclose(f);
	if (failed) return IMPORT_UNREADABLE;
	head[len] = '\0';
	const char *p = head;
	while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
	/* MAIL, sec 1636: an mbox's `From ` line, or a message opening with a
	 * header every mail carries one of -- as the node sniffs it. Asked
	 * FIRST, by how the file opens: a mail carrying an invitation holds a
	 * VEVENT in its first bytes, and was named Calendar (fuzzypickles,
	 * inbox 20261204T1300Z). */
	static const char *const opens[] = { "From ", "Return-Path:", "Received:", "From:", "Message-ID:", "Date:",
	                                     "Delivered-To:", "MIME-Version:" };
	for (size_t o = 0; o < sizeof opens / sizeof opens[0]; o++)
		if (!strncasecmp(p, opens[o], strlen(opens[o]))) return IMPORT_MAIL;
	/* A CALENDAR WITH EVENTS, sec 1626, named for them; its journals are
	 * read too. */
	if (strstr(head, "BEGIN:VEVENT") || strstr(head, "BEGIN:VTODO")) return IMPORT_CALENDAR;
	if (strstr(head, "BEGIN:VCALENDAR") || strstr(head, "BEGIN:VJOURNAL")) return IMPORT_KNOTES;
	/* AN ADDRESS BOOK, sec 1621. */
	if (strstr(head, "BEGIN:VCARD")) return IMPORT_VCARD;
	return *p == '{' ? IMPORT_KEEP : IMPORT_UNKNOWN;
}

/* Whether `name` ends in `ext`. */
static int has_ext(const char *name, const char *ext) {
	size_t n = strlen(name), e = strlen(ext);
	return n > e && strcmp(name + n - e, ext) == 0;
}

/* A NOTE AS A TEXT FILE, sec 2195, by its name: nothing in it says so. */
static int is_text_note(const char *name) {
	const char *dot = strrchr(name, '.');
	return dot && dot != name && (!strcasecmp(dot, ".md") || !strcasecmp(dot, ".markdown") || !strcasecmp(dot, ".txt"));
}

/* WHETHER ANYTHING UNDER `dir` is what the node reads below an export's top. */
static int something_below(const char *dir, int depth, size_t *scanned) {
	struct dirent *ent;
	int found = 0;
	DIR *d = depth < 16 ? opendir(dir) : NULL;

	if (!d) return 0;
	while (!found && *scanned < IMPORT_DIR_SCAN_MAX && (ent = readdir(d)) != NULL) {
		char full[1024];
		struct stat st;

		++*scanned;
		if (ent->d_name[0] == '.' || (size_t)snprintf(full, sizeof full, "%s/%s", dir, ent->d_name) >= sizeof full
		    || lstat(full, &st) != 0)
			continue;
		found = S_ISDIR(st.st_mode)
		                ? something_below(full, depth + 1, scanned)
		                : S_ISREG(st.st_mode)
		                          && (is_text_note(ent->d_name) || has_ext(ent->d_name, ".ics") || has_ext(ent->d_name, ".vcf")
		                              || has_ext(ent->d_name, ".eml") || has_ext(ent->d_name, ".mbox"));
	}
	closedir(d);
	return found;
}

/* Every export file in `dir`. Returns non-zero only if the directory itself
 * could not be read. */
static int import_directory(const char *dir, int *saw_keep, int *saw_knotes, int *saw_vcard, int *saw_mail,
                            int *saw_text, size_t *skipped) {
	size_t scanned = 0;
	struct dirent *ent;
	DIR *d = opendir(dir);

	if (!d) return 1;
	while ((ent = readdir(d)) != NULL) {
		char full[1024];
		struct stat st;
		int what;

		if (++scanned > IMPORT_DIR_SCAN_MAX) break;
		if (ent->d_name[0] == '.') continue;
		if (is_text_note(ent->d_name)) {
			*saw_text |= strcmp(ent->d_name, "Labels.txt") != 0; /* Takeout's own */
			continue;
		}
		if (!has_ext(ent->d_name, ".json") && !has_ext(ent->d_name, ".ics") && !has_ext(ent->d_name, ".vcf")
		    && !has_ext(ent->d_name, ".eml") && !has_ext(ent->d_name, ".mbox"))
			continue;

		if ((size_t)snprintf(full, sizeof(full), "%s/%s", dir, ent->d_name) >= sizeof(full) ||
		    stat(full, &st) != 0 || !S_ISREG(st.st_mode)) {
			(*skipped)++;
			continue;
		}
		what = sniff_one_file(full);
		if (what == IMPORT_KEEP) {
			*saw_keep = 1;
		} else if (what == IMPORT_KNOTES) {
			*saw_knotes = 1;
		} else if (what == IMPORT_VCARD) {
			*saw_vcard = 1;
		} else if (what == IMPORT_CALENDAR) {
			*saw_knotes = 2;
		} else if (what == IMPORT_MAIL) {
			*saw_mail = 1;
		} else {
			(*skipped)++;
		}
	}
	closedir(d);
	return 0;
}

/* The one call state of a run: every request goes to this node. */
static fzn_rpc_t g_call;
/* And under --at the one through this node, which `g_call` then asks the other
 * machine by (sec 1834). */
static fzn_rpc_t g_through;

/* The last call's failure, as a person reads it: the node's own words where
 * it gave some, otherwise what went wrong getting an answer at all. */
/* A NODE FROM BEFORE THE UPGRADE (fuzzypickles, "the day something goes
 * wrong" item 7): a new program asking a node still running the last
 * release's reads its answers as unparsable or its verbs as unknown, which
 * says nothing a person can act on. The node's program file deleted, and
 * another at its name, is what an upgrade leaves until it starts again. */
static void say_if_node_replaced(void) {
	char program[4096];
	int fd = -1;
	/* THIS MACHINE'S OWN NODE, asked of another too: a call at another names no socket, and the
	 * default one may be another program's. */
	const char *own = g_call.node_socket[0] ? g_call.node_socket : g_through.node_socket;
	const fzn_client_err_t c = own[0] ? fzn_client_connect(own, &fd)
	                                                 : fzn_client_connect_default(&fd);
	if (c != FZN_CLIENT_OK) return;
	const int replaced = fzn_peer_program_replaced(fd, program, sizeof program);
	fzn_client_close(fd);
	if (replaced)
		say("the node running is from before the upgrade: %s was replaced since it started, so start the node "
		    "again\n",
		    program);
}

/*
 * A SETTING IN A REFUSAL, said as config-set takes it (sec 1982): the node
 * writes net/address and message/unsend, and config-set wanted dots. A word
 * with a slash in it is a setting's key where the schema has one by its
 * dots, and only then rewritten; the step that changes it said after.
 */
/* Its type where a setting goes by `dotted` (-1 a type unsaid), else 0. */
static int setting_named(const char *dotted) {
	static fzn_rpc_config_schema_resp_t one;
	if (fzn_rpc_config_schema(&g_call, dotted, strlen(dotted), &one) != FZN_RPC_OK) return 0;
	for (size_t i = 0; i < one.count; i++)
		if (one.entries[i].key_len >= strlen(dotted) && !memcmp(one.entries[i].key, dotted, strlen(dotted)))
			return one.entries[i].type ? (int)one.entries[i].type : -1;
	return 0;
}

static int call_failed(int rc) {
	char why[sizeof g_call.error], said[sizeof g_call.error], key[sizeof g_call.error] = "";
	int type = 0;
	snprintf(why, sizeof why, "%s", g_call.error[0] ? g_call.error : fzn_rpc_err_str(rc));
	size_t o = 0;
	for (const char *p = why; *p && o + 1 < sizeof said;) {
		size_t n = 0;
		while ((p[n] >= 'a' && p[n] <= 'z') || p[n] == '_' || p[n] == '-' || p[n] == '/' || p[n] == '.') n++;
		while (n && (p[n - 1] == '.' || p[n - 1] == '/')) n--;
		const int starts = p == why || !((p[-1] >= 'a' && p[-1] <= 'z') || p[-1] == '/' || p[-1] == '_');
		if (n && starts && memchr(p, '/', n) && p[0] != '/' && n < sizeof key) {
			char dotted[sizeof key];
			memcpy(dotted, p, n);
			dotted[n] = '\0';
			for (char *d = dotted; *d; d++)
				if (*d == '/') *d = '.';
			const int named = setting_named(dotted);
			if (named) {
				if (!key[0]) {
					memcpy(key, dotted, n + 1);
					type = named;
				}
				o += (size_t)snprintf(said + o, sizeof said - o, "%s", dotted);
				if (o >= sizeof said) o = sizeof said - 1;
				p += n;
				continue;
			}
		}
		const size_t step = n ? n : 1;
		for (size_t i = 0; i < step && o + 1 < sizeof said; i++) said[o++] = p[i];
		p += step;
	}
	said[o] = '\0';
	say("error: %s\n", said);
	say_if_node_replaced();
	/* THE STEP THAT CHANGES IT, where the refusal is about a setting. */
	if (!strcmp(key, "net.address"))
		say("where this host is reached is set by config-set --key net.address --value HOST:PORT\n");
	else if (key[0] && type == FZN_SCHEMA_FLAG)
		say("config-set --key %s --value on turns it on\n", key);
	else if (key[0])
		say("config-get --key %s says it, and config-set --key %s --value V changes it\n", key, key);
	else if (strstr(why, "has no address"))
		say("where this host is reached is set by config-set --key net.address --value HOST:PORT\n");
	return 1;
}

/* Whether `s` runs to between `least` and `most` bytes: what a request can
 * carry, said here in this program's words before anything is asked. */
/* A contact on a command line: a name, or its 64-hex key, which reaches one of
 * two sharing a name (sec 893). */
#define CLI_WHO_MAX 64

static int length_in(const char *s, size_t least, size_t most) {
	const size_t n = strlen(s);
	return n >= least && n <= most;
}

/* THE CONTACT `who` NAMES, by its name or the key peer-list prints (sec
 * 1982): its entry, or NULL with `*why` saying why -- nobody, two sharing
 * the name, or the node not saying. */
static const fzn_rpc_peer_list_entry_t *contact_named(fzn_rpc_t *c, const char *who, const char **why) {
	static fzn_rpc_peer_list_resp_t peers;
	static const uint8_t none[32];
	const fzn_rpc_peer_list_entry_t *found = NULL;
	size_t named = 0;
	uint8_t key[32];
	const int by_key = strlen(who) == 64u && fzn_hex_decode(who, key, sizeof key) == 0;
	*why = NULL;
	if (peer_list_active(c, &peers) != FZN_RPC_OK) {
		*why = "the node did not list its contacts";
		return NULL;
	}
	for (size_t i = 0; i < peers.count; i++) {
		const fzn_rpc_peer_list_entry_t *e = &peers.entries[i];
		if (by_key ? memcmp(e->root_pubkey, key, 32) == 0 ||
		                     (memcmp(e->host_pubkey, none, 32) != 0 && memcmp(e->host_pubkey, key, 32) == 0)
		           : strcmp(e->name, who) == 0) {
			found = e;
			named++;
		}
	}
	if (named == 1) return found;
	*why = named ? "two contacts have that name: give the key peer-list prints" : "no such contact";
	return NULL;
}

/* WHETHER A GROUP GOES BY `group`, a name or its 64-hex id: 1, 0, -1 the
 * node could not say. */
static int group_known(fzn_rpc_t *c, const char *group) {
	static fzn_rpc_group_list_resp_t groups;
	char hex[65];
	if (fzn_rpc_group_list(c, &groups) != FZN_RPC_OK) return -1;
	for (size_t i = 0; i < groups.count; i++) {
		fzn_hex_encode(groups.entries[i].chat_id, 32, hex);
		if (strcmp(groups.entries[i].name, group) == 0 || strcmp(hex, group) == 0) return 1;
	}
	return 0;
}

/*
 * A FILE INTO THE NODE A STEP AT A TIME, as the window adds one (sec 1707):
 * begun, then asked after until it is stored, how far said on a terminal.
 * In one request the node's answer was waited for ten seconds while it went
 * on storing, and 50 MB on a loaded machine was "could not store" (sec
 * 1982). ^C cancels it at the node; two minutes with no step taken ends it,
 * cancelled, said. A node with no steps is asked the old way.
 */
static volatile sig_atomic_t add_stopped;
static void add_on_signal(int sig) {
	(void)sig;
	add_stopped = 1;
}

static int blob_add_stepped(const char *path, uint8_t tier, fzn_rpc_blob_add_resp_t *out) {
	uint64_t id = 0;
	if (fzn_rpc_blob_add_begin(&g_call, path, strlen(path), tier, &id) != FZN_RPC_OK)
		return fzn_rpc_blob_add(&g_call, path, strlen(path), tier, out);
	const char *base = strrchr(path, '/');
	base = base ? base + 1 : path;
	const int tty = isatty(STDERR_FILENO);
	void (*was)(int) = signal(SIGINT, add_on_signal);
	add_stopped = 0;
	uint64_t last_done = 0;
	time_t moved = time(NULL);
	int said = 0, rc = FZN_RPC_OK;
	for (;;) {
		fzn_rpc_blob_add_progress_t p;
		rc = fzn_rpc_blob_add_poll(&g_call, id, &p);
		if (rc != FZN_RPC_OK) break;
		if (p.state == FZN_RPC_BLOB_ADD_DONE) {
			*out = p.added;
			break;
		}
		if (p.state == FZN_RPC_BLOB_ADD_FAILED || p.state == FZN_RPC_BLOB_ADD_NONE) {
			snprintf(g_call.error, sizeof g_call.error, "%s",
			         p.state == FZN_RPC_BLOB_ADD_FAILED && p.why[0] ? p.why : "the node let it go before it was stored");
			rc = FZN_RPC_ERR_STORAGE_IO;
			break;
		}
		if (p.done != last_done || p.state == FZN_RPC_BLOB_ADD_QUEUED) {
			last_done = p.done;
			moved = time(NULL);
		}
		if (add_stopped || time(NULL) - moved > 120) {
			(void)fzn_rpc_blob_add_cancel(&g_call, id);
			snprintf(g_call.error, sizeof g_call.error, "%s",
			         add_stopped ? "stopped, as asked: nothing of it is kept"
			                     : "the node took no step storing it for two minutes, so it was cancelled");
			rc = FZN_RPC_ERR_STORAGE_IO;
			break;
		}
		if (tty) {
			cli_safe_t n;
			if (p.state == FZN_RPC_BLOB_ADD_QUEUED)
				fprintf(stderr, "\rstoring %s: waiting, %llu in line   ", cli_safe(base, &n), (unsigned long long)p.place);
			else
				fprintf(stderr, "\rstoring %s: %llu%%   ", cli_safe(base, &n),
				        (unsigned long long)(p.total ? p.done * 100u / p.total : 0u));
			said = 1;
		}
		const struct timespec nap = { 0, 200L * 1000L * 1000L };
		(void)nanosleep(&nap, NULL);
	}
	if (said) fputs("\r\033[K", stderr);
	signal(SIGINT, was);
	return rc;
}

/* A REFUSAL ABOUT A CONTACT OR GROUP, said as the one that is not there
 * where that is why, the node's own words otherwise (sec 1982). */
static int who_failed(int rc, const char *contact, const char *group) {
	/* The node's refusal, kept over the questions below: each asks the
	 * node again, which clears it, and a refusal such as "two contacts
	 * have that name" was said as the code's own words (fuzzypickles). */
	static char refused[sizeof g_call.error];
	const char *why = NULL;
	snprintf(refused, sizeof refused, "%s", g_call.error);
	if (group && group_known(&g_call, group) == 0) {
		say("no such group: %s (group-list lists them)\n", group);
		return 1;
	}
	if (contact && !contact_named(&g_call, contact, &why) && why && strcmp(why, "no such contact") == 0) {
		say("no such contact: %s (peer-list lists them)\n", contact);
		return 1;
	}
	snprintf(g_call.error, sizeof g_call.error, "%s", refused);
	return call_failed(rc);
}

static int do_notes_import(const char *path, const char *label) {
	static fzn_rpc_notes_add_resp_t parent;
	static fzn_rpc_notes_import_resp_t r;
	struct stat st;
	uint8_t root[32];
	const char *title;
	size_t skipped = 0;
	int saw_keep = 0, saw_knotes = 0, saw_vcard = 0, saw_mail = 0, saw_text = 0, is_dir;
	static char named[256];

	if (!path) {
		say("notes-import requires --file PATH\n");
		return 2;
	}
	if (stat(path, &st) != 0) {
		say("could not read %s\n", path);
		return 1;
	}
	is_dir = S_ISDIR(st.st_mode);

	if (is_dir) {
		if (import_directory(path, &saw_keep, &saw_knotes, &saw_vcard, &saw_mail, &saw_text, &skipped) != 0) {
			say("could not read the directory %s\n", path);
			return 1;
		}
		/* A TAKEOUT FROM ITS TOP, sec 985: the node finds the notes in it, and
		 * this looked for them in the folder itself and called it empty. */
		static const char *const DEEPER[] = {"Keep", "Takeout/Keep"};
		static char deeper[1024];
		for (size_t i = 0; !saw_keep && !saw_knotes && !saw_vcard && !saw_mail && !saw_text && i < 2; i++) {
			const int n = snprintf(deeper, sizeof deeper, "%s/%s", path, DEEPER[i]);
			if (n > 0 && (size_t)n < sizeof deeper && stat(deeper, &st) == 0 && S_ISDIR(st.st_mode)
			    && import_directory(deeper, &saw_keep, &saw_knotes, &saw_vcard, &saw_mail, &saw_text, &skipped) == 0
			    && saw_keep)
				path = deeper;
		}
		if (!saw_keep && !saw_knotes && !saw_vcard && !saw_mail && !saw_text) {
			size_t scanned = 0;
			saw_text = something_below(path, 0, &scanned);
		}
	} else {
		int what = sniff_one_file(path);
		if (is_text_note(path) && (what == IMPORT_UNKNOWN || has_ext(path, ".md"))) what = IMPORT_TEXT;
		switch (what) {
			case IMPORT_KEEP: saw_keep = 1; break;
			case IMPORT_KNOTES: saw_knotes = 1; break;
			case IMPORT_VCARD: saw_vcard = 1; break;
			case IMPORT_CALENDAR: saw_knotes = 2; break;
			case IMPORT_MAIL: saw_mail = 1; break;
			case IMPORT_TEXT: saw_text = 1; break;
			case IMPORT_UNKNOWN:
				say(
				        "%s is not a note (.md, .txt, Keep's JSON), a KNotes calendar (VJOURNAL), an "
				        "address book (vCard) or mail (.eml, mbox)\n",
				        path);
				return 1;
			default:
				say(
				        "could not read %s (or it is larger than this can import)\n", path);
				return 1;
		}
	}

	/* Named for what was actually found, not for what was hoped for. */
	if (label) {
		title = label;
	} else if (saw_text) {
		/* A FOLDER OF NOTES KEEPS ITS NAME. */
		char whole[4096];
		const char *base = is_dir && realpath(path, whole) ? strrchr(whole, '/') : NULL;
		snprintf(named, sizeof named, "%.250s", base && base[1] ? base + 1 : "Imported notes");
		title = named;
	} else if (saw_mail && !saw_keep && !saw_knotes && !saw_vcard) {
		title = "Mail";
	} else if (saw_vcard && !saw_keep && !saw_knotes) {
		title = "Address book";
	} else if (saw_knotes == 2 && !saw_keep && !saw_vcard) {
		title = "Calendar";
	} else if (saw_keep + !!saw_knotes + saw_vcard + saw_mail > 1) {
		title = "Imported notes";
	} else if (saw_knotes) {
		title = "Imported from KNotes";
	} else {
		title = "Imported from Keep";
	}

	if (!saw_keep && !saw_knotes && !saw_vcard && !saw_mail && !saw_text) {
		if (is_dir) {
			printf("nothing to import: %s holds no notes (.md, .txt, Keep's .json), calendars "
			       "(.ics), address books (.vcf) or mail (.eml, .mbox)\n",
			       path);
		} else {
			printf("nothing to import: %s holds no notes\n", path);
		}
		return skipped > 0 ? 1 : 0;
	}

	/* The node they all go under, so an import can be undone by moving or
	 * ignoring one thing rather than hunting for what arrived. */
	memset(root, 0, sizeof(root));
	if (fzn_rpc_notes_add(&g_call, root, title, strlen(title), "", 0, 0, 0, FZN_NOTE_TYPE_FOLDER,
	                       &parent) != FZN_RPC_OK) {
		say("could not create the node to import under\n");
		return 1;
	}

	if (fzn_rpc_notes_import(&g_call, parent.id, path, strlen(path), &r) != FZN_RPC_OK) {
		say("%s\n", g_call.error);
		return 1;
	}
	if (!r.imported && !r.already && !r.undated && !r.refused && !r.updated) {
		printf("nothing to import: %s holds no notes; the folder \"%s\" is empty\n", path, title);
		return 0;
	}
	printf("imported %zu note(s) under \"%s\"\n", r.imported, title);
	/*
	 * WHAT A SECOND RUN DID, said rather than left to be inferred from a
	 * count of zero. fuzzypickles sec 22 settled skip-and-report: a note already here is
	 * left exactly as it is, edits included, and the user is told how many
	 * that was. "imported 0" alone would read as a failure.
	 */
	if (r.already > 0)
		printf("%zu note(s) were already imported and were left untouched, including any "
		       "changes you have made to them here\n",
		       r.already);
	/* A LATER REVISION of a held entry, event or task, sec 1659: written
	 * over it, the earlier kept in its history. */
	if (r.updated > 0)
		printf("%zu held item(s) were replaced by a later revision in the export; the "
		       "earlier one is kept in each item's history\n",
		       r.updated);
	/*
	 * And the ones that cannot be recognised at all, because the export gave
	 * them no creation time. These are imported EVERY run, so saying so is
	 * the difference between a user understanding a growing pile and
	 * assuming the de-duplication is broken.
	 */
	if (r.undated > 0)
		printf("%zu note(s) carry no creation time in the export, so they cannot be "
		       "recognised on a later import and will arrive again\n",
		       r.undated);
	/* What stayed behind, said while the export is still at hand: a file a
	 * Keep note names that is not there (sec 1853), or a contact's photo past
	 * what an entry holds. */
	if (r.attached > 0)
		printf("%zu note(s) had attachments that could not be brought: they are still in the export\n",
		       r.attached);
	printf("id: ");
	print_hex(parent.id, sizeof(parent.id));
	printf("\n");
	/*
	 * Everything that did not come across, said plainly and while the export
	 * still exists. A count alone would leave the user knowing something was
	 * lost and not what.
	 */
	/* ONE HELD THAT CANNOT BE READ HERE, sec 2440: none refused, and by its day. */
	for (const char *t = r.refused_titles, *nl; *t; t = nl + 1) {
		nl = strchr(t, '\n');
		if (!strncmp(t, "unread: ", 8))
			printf("one kept since %.*s cannot be read on that host yet: if it is one of these, changed since, "
			       "it is there twice\n", (int)(nl - t - 8), t + 8);
	}
	if (r.refused > 0) {
		printf("\n%zu note(s) were NOT imported", r.refused);
		if (r.pending) printf(" (%zu import once their content is here)", r.pending);
		printf(":\n");
		for (const char *t = r.refused_titles, *nl; *t; t = nl + 1) {
			nl = strchr(t, '\n');
			if (!strncmp(t, "unread: ", 8)) continue;
			char shown[3 * FZN_RPC_NOTES_TITLE_MAX + 1];
			fzn_rpc_tty_escape(t, (size_t)(nl - t), shown, sizeof shown);
			printf("  %s\n", shown);
		}
	}
	return r.refused || skipped ? 1 : 0;
}

/*
 * call-watch: a line when a call starts ringing for this user -- `ring ID
 * audio` or `ring ID video`, the caller's contact name after it where
 * known and `in GROUP` after that for a group's call -- `missed ID REASON
 * [NAME]` when one stops ringing without being answered or turned away,
 * `over ID` after it and whenever any other one stops ringing here, for
 * whatever reason (sec 2096), and `quiet` once none rings any more, until
 * it is killed. `hushed ID` after a ring line says to ring for it without a
 * sound (sec 2322). For a phone's daemon service, which turns the first into
 * the incoming-call notification and the second into taking it down.
 *
 * Woken by the node's `event call`, and read every two seconds as well:
 * the node drops an event rather than block, and a ring missed for a
 * minute is a call missed. (Until fuzznet 6b52488 a ring's own event never
 * arrived at all, 20261112T0450Z.) Ends with status 1 if the
 * node cannot be asked at the start; afterwards a node that goes away is
 * waited for, since the service restarts it.
 */
/* A NAME AS ONE WORD OF THE LINE: in double quotes where it holds a space
 * (fzn_rpc_quoted_name, sec 2037), a `"` or `\` in it after a `\` -- and in
 * them too where it is the word `also` or begins with `+`, so neither reads
 * as the marker of who else is rung or its count (sec 2073). */
static const char *watch_name(const char *name, char *quoted, size_t cap) {
	const char *word = fzn_rpc_quoted_name(name, quoted, cap);
	if (word == name && (strcmp(name, "also") == 0 || name[0] == '+')) {
		snprintf(quoted, cap, "\"%s\"", name);
		word = quoted;
	}
	return word;
}

/* WHO CALLS, as the line's last words: the caller's contact name, only where
 * the node says whose the call is and it is a contact; and for a group's call
 * (sec 1984) ` in GROUP` after it, this user's name for the group -- the
 * caller `someone` where no contact is -- so a reader that shows the rest of
 * the line as who calls says "cy in Cabin", as the window's call bar does
 * (sec 2012). Every name as `watch_name` writes it, a lone caller's too
 * (sec 2089): unquoted, "Bo also cy" read as Bo with cy rung beside, and
 * "Bo in Town" as Bo in the group Town. Empty for a call of its own from no
 * contact. */
static void caller_words(fzn_rpc_t *c, const fzn_rpc_entry_t *e, char *out, size_t cap) {
	char name[FZN_RPC_PEER_NAME_MAX + 1] = "", group[FZN_RPC_PEER_NAME_MAX + 1] = "";
	char quoted_name[2 * FZN_RPC_PEER_NAME_MAX + 3], quoted_group[2 * FZN_RPC_PEER_NAME_MAX + 3];
	if (e->has_user) fzn_rpc_user_name(c, e->user, name, sizeof name);
	if (e->has_group) fzn_rpc_group_name_of(c, e->group, group, sizeof group);
	if (group[0])
		snprintf(out, cap, " %s in %s", name[0] ? watch_name(name, quoted_name, sizeof quoted_name) : "someone",
		         watch_name(group, quoted_group, sizeof quoted_group));
	else snprintf(out, cap, "%s%s", name[0] ? " " : "", name[0] ? watch_name(name, quoted_name, sizeof quoted_name) : "");
}

/* WHO ELSE THE CALL RINGS, sec 2073, as the ring line's last words, after
 * WHO: ` also NAME... [+N]`, each a contact's name as `watch_name` writes
 * it, then `+N` for N
 * rung who are no contact here or were not named (sec 2054's OTHERS names
 * at most FZN_RPC_OTHERS_MAX). Empty for a call of two and a group's call,
 * so a ring line from before reads as it did. */
static void others_words(fzn_rpc_t *c, const fzn_rpc_entry_t *e, char *out, size_t cap) {
	out[0] = '\0';
	if (!e->others_total) return;
	size_t at = (size_t)snprintf(out, cap, " also");
	size_t unnamed = e->others_total > e->n_others ? (size_t)(e->others_total - e->n_others) : 0u;
	for (size_t i = 0; i < e->n_others && at < cap; i++) {
		char name[FZN_RPC_PEER_NAME_MAX + 1] = "", quoted[2 * FZN_RPC_PEER_NAME_MAX + 3];
		if (!fzn_rpc_user_name(c, e->others[i], name, sizeof name) || !name[0]) {
			unnamed++;
			continue;
		}
		at += (size_t)snprintf(out + at, cap - at, " %s", watch_name(name, quoted, sizeof quoted));
	}
	if (unnamed && at < cap) snprintf(out + at, cap - at, " +%zu", unnamed);
}

/* ` also NAME... [+N]` as `others_words` says it: room for every name quoted. */
#define WATCH_OTHERS_MAX (FZN_RPC_OTHERS_MAX * (2 * FZN_RPC_PEER_NAME_MAX + 4) + 32)

/* `ring ID audio|video [WHO] [also NAME... [+N]]`, WHO as `caller_words`
 * says it and who else is rung as `others_words` does, into `said`. */
static void say_ring(fzn_rpc_t *c, const fzn_rpc_entry_t *e, char said[WATCH_OTHERS_MAX]) {
	char who[4 * FZN_RPC_PEER_NAME_MAX + 16];
	caller_words(c, e, who, sizeof who);
	others_words(c, e, said, WATCH_OTHERS_MAX);
	printf("ring %s %s%s%s\n", e->id, e->kinds & FZN_RPC_VIDEO ? "video" : "audio", who, said);
}

/* WHO ELSE IS RUNG, SAID AGAIN, sec 2089: `ringing ID also NAME... [+N]`,
 * the whole of it as it now stands, where it is not what the call's `ring`
 * line or the last such line said. A ring line is printed once, and the
 * hub tells a member who else is rung after it rings (sec 2054), so one
 * read between the two ended at WHO and a name learnt later was never
 * said. Nothing where nobody else is rung any more. `said` holds what was
 * last said, and is brought up to date. */
static void say_ringing(fzn_rpc_t *c, const fzn_rpc_entry_t *e, char said[WATCH_OTHERS_MAX]) {
	static char now[WATCH_OTHERS_MAX];
	others_words(c, e, now, sizeof now);
	if (!now[0] || strcmp(now, said) == 0) return;
	printf("ringing %s%s\n", e->id, now);
	memcpy(said, now, sizeof now);
}

/* `missed ID REASON [WHO]`, as `ring` says its caller. */
static void say_missed(fzn_rpc_t *c, const fzn_rpc_entry_t *e, const char *why) {
	char who[4 * FZN_RPC_PEER_NAME_MAX + 16];
	caller_words(c, e, who, sizeof who);
	printf("missed %s %s%s\n", e->id, why, who);
}

/* `hushed ID` after a call's `ring` line where its caller, or its group, is kept
 * quiet here (secs 2288, 2322), and `aloud ID` where that ends while it rings. A host that
 * does not say, an older one, keeps nobody quiet, and one that gave no answer changes nothing. */
static void say_hushed(fzn_rpc_t *c, const fzn_rpc_entry_t *e, int *hushed) {
	fzn_rpc_quiet_t q;
	const int rc = fzn_rpc_quiet(c, e->has_group ? e->group : e->has_user ? e->user : NULL, &q);
	const int now = rc == FZN_RPC_OK ? q.why != FZN_RPC_QUIET_HEARD : *hushed;
	if (now != *hushed) printf("%s %s\n", now ? "hushed" : "aloud", e->id);
	*hushed = now;
}

static int do_call_watch(void) {
	fzn_rpc_t *c = &g_call;
	static fzn_rpc_entry_t had[FZN_RPC_CALLS_MAX], now[FZN_RPC_CALLS_MAX];
	/* WHO ELSE EACH CALL RINGING IN WAS SAID TO RING, by its place in `had`
	 * and then `now` (sec 2089). */
	static char had_said[FZN_RPC_CALLS_MAX][WATCH_OTHERS_MAX], now_said[FZN_RPC_CALLS_MAX][WATCH_OTHERS_MAX];
	static int had_hushed[FZN_RPC_CALLS_MAX], now_hushed[FZN_RPC_CALLS_MAX];
	size_t had_n = 0, n = 0;
	if (fzn_rpc_calls(c, had, FZN_RPC_CALLS_MAX, &had_n) != FZN_RPC_OK) {
		say("%s\n", c->error);
		return 1;
	}
	int ringing = 0;
	for (size_t i = 0; i < had_n; i++) {
		had_said[i][0] = '\0';
		if (had[i].state != FZN_RPC_RINGING_IN) continue;
		say_ring(c, &had[i], had_said[i]);
		had_hushed[i] = 0;
		say_hushed(c, &had[i], &had_hushed[i]);
		ringing = 1;
	}
	fflush(stdout);
	int fd = -1;
	static fzn_rpc_node_events_t nev;
	nev.fd = -1;
	for (;;) {
		if (fd < 0) fd = fzn_rpc_node_events_open(&nev, c->node_socket) == 0 ? nev.fd : -1;
		struct pollfd p = {.fd = fd, .events = POLLIN};
		const int ready = fd >= 0 ? poll(&p, 1, 2000) : (sleep(2), 0);
		if (ready < 0 && errno != EINTR) break;
		if (ready > 0) {
			char subject[32], name[80];
			int got;
			while ((got = fzn_rpc_node_events_next(&nev, subject, sizeof subject, name, sizeof name)) == 1)
				; /* any event: the calls are read below either way */
			if (got < 0) {
				fzn_rpc_node_events_close(&nev);
				fd = -1;
			}
		}
		if (fzn_rpc_calls(c, now, FZN_RPC_CALLS_MAX, &n) != FZN_RPC_OK) continue;
		/* MISSED: a call that rang in and left the list without this user
		 * taking it or turning it away anywhere, as the node says why
		 * (fuzznet secs 1082, 1090). Said before `quiet`, so a service
		 * that takes the ring down can leave the missed call up. */
		/* OVER, sec 2096: every call that rang in here and rings no more --
		 * answered or turned away here or on another of this user's
		 * devices, hung up, missed, its host restarted -- after its
		 * `missed` line where it has one, so a reader takes down each ring
		 * as it stops, and not only all of them at `quiet`. */
		for (size_t j = 0; j < had_n; j++) {
			if (had[j].state != FZN_RPC_RINGING_IN) continue;
			int still = 0, rings_on = 0;
			for (size_t i = 0; i < n && !still; i++)
				if (strcmp(had[j].id, now[i].id) == 0) {
					still = 1;
					rings_on = now[i].state == FZN_RPC_RINGING_IN;
				}
			if (rings_on) continue;
			char why[FZN_RPC_REASON_MAX] = "";
			if (!still && fzn_rpc_ended(c, had[j].id, why, sizeof why) == FZN_RPC_OK && fzn_rpc_missed(why))
				say_missed(c, &had[j], why);
			printf("over %s\n", had[j].id);
		}
		int rings = 0;
		for (size_t i = 0; i < n; i++) {
			now_said[i][0] = '\0';
			if (now[i].state != FZN_RPC_RINGING_IN) continue;
			rings = 1;
			size_t known = had_n;
			for (size_t j = 0; j < had_n && known == had_n; j++)
				if (strcmp(had[j].id, now[i].id) == 0 && had[j].state == FZN_RPC_RINGING_IN) known = j;
			if (known == had_n) {
				say_ring(c, &now[i], now_said[i]);
				now_hushed[i] = 0;
			} else {
				now_hushed[i] = had_hushed[known];
				memcpy(now_said[i], had_said[known], sizeof now_said[i]);
				say_ringing(c, &now[i], now_said[i]);
			}
			say_hushed(c, &now[i], &now_hushed[i]);
		}
		if (ringing && !rings) printf("quiet\n");
		ringing = rings;
		memcpy(had, now, n * sizeof now[0]);
		memcpy(had_said, now_said, n * sizeof now_said[0]);
		memcpy(had_hushed, now_hushed, n * sizeof now_hushed[0]);
		had_n = n;
		fflush(stdout);
	}
	fzn_rpc_node_events_close(&nev);
	return 1;
}

static int do_sticker_import(const char *spec_path, const char *out_path);

/* A path that is not there and carries a glob character is a pattern the
 * shell did not expand -- quoted, or from a script -- and is expanded here. */
static int is_pattern(const char *path) {
#ifdef _WIN32
	(void)path;
	return 0;
#else
	struct stat st;
	return stat(path, &st) != 0 && strpbrk(path, "*?[") != NULL;
#endif
}

/*
 * Several specs, each handled as the one-file command handles it, the host
 * reading the art. One that fails is reported and the rest go on; the exit
 * status says whether any failed.
 */
static int do_sticker_import_many(const char **args, size_t arg_count, const char *out_path) {
	struct stat st;
	if (out_path && (stat(out_path, &st) != 0 || !S_ISDIR(st.st_mode))) {
		say("--out with several files needs a directory, to write each under its id\n");
		return 1;
	}
	size_t done = 0, failed = 0, total = 0;
	for (size_t a = 0; a < arg_count; a++) {
		const char *one[1] = {args[a]};
		const char *const *paths = one;
		size_t path_count = 1;
#ifndef _WIN32
		glob_t g;
		memset(&g, 0, sizeof g);
		if (is_pattern(args[a])) {
			int flags = 0;
#ifdef GLOB_TILDE
			flags |= GLOB_TILDE;
#endif
			if (glob(args[a], flags, NULL, &g) != 0 || g.gl_pathc == 0) {
				say("%s matches nothing\n", args[a]);
				failed++;
				total++;
				globfree(&g);
				continue;
			}
			paths = (const char *const *)g.gl_pathv;
			path_count = g.gl_pathc;
		}
#endif
		for (size_t p = 0; p < path_count; p++) {
			total++;
			printf("%s:\n", paths[p]);
			if (do_sticker_import(paths[p], out_path) == 0) done++;
			else failed++;
		}
#ifndef _WIN32
		globfree(&g);
#endif
	}
	printf("%zu of %zu imported%s", done, total, failed ? ", " : "\n");
	if (failed) printf("%zu failed\n", failed);
	return failed ? 1 : 0;
}

/* A sticker collection from a spec file and the art beside it (fuzzypickles
 * fuzzypickles sec 15's import), which the node builds; paths are relative to the spec.
 * With `out_path` it is written there as well, as a pack file: ID.fzs in a
 * directory. Kept either way, since forgetting it after could forget a pack
 * the user already had, the same art building the same root. */
static int do_sticker_import(const char *spec_path, const char *out_path) {
	if (!spec_path) {
		say("sticker-import requires --file PATH (a pack spec)\n");
		return 2;
	}
	char full[PATH_MAX];
	if (!fzn_rpc_realpath(spec_path, full)) {
		say("could not read %s\n", spec_path);
		return 1;
	}
	uint8_t root[32];
	int host_only = 0;
	if (fzn_rpc_sticker_put(&g_call, full, strlen(full), root, &host_only) != FZN_RPC_OK) {
		say("%s: %s\n", spec_path, g_call.error);
		return 1;
	}
	char hex[65];
	fzn_hex_encode(root, 32, hex);
	if (!out_path) {
		printf("imported on the node: %s%s\n", hex,
		       host_only ? " (kept for this host only: it may not set the estate's settings)" : "");
		return 0;
	}
	/* The id names the file, so it is known only once one is written. */
	char dest[PATH_MAX];
	struct stat st;
	const int into_dir = stat(out_path, &st) == 0 && S_ISDIR(st.st_mode);
	if (!fzn_rpc_realpath(into_dir ? out_path : ".", dest)) return 1;
	char temp[PATH_MAX + 32];
	if (into_dir)
		snprintf(temp, sizeof temp, "%s/.pack.%ld", dest, (long)getpid());
	else if (out_path[0] == '/')
		snprintf(temp, sizeof temp, "%s", out_path);
	else
		snprintf(temp, sizeof temp, "%s/%s", dest, out_path);
	uint64_t id = 0;
	if (fzn_rpc_sticker_file_write(&g_call, root, temp, strlen(temp), &id) != FZN_RPC_OK) {
		say("%s: %s\n", spec_path, g_call.error);
		return 1;
	}
	if (into_dir) {
		char named[PATH_MAX + 32];
		snprintf(named, sizeof named, "%s/%" PRIu64 ".fzs", dest, id);
		if (rename(temp, named) != 0) {
			say("could not write %s\n", named);
			return 1;
		}
		printf("wrote %s\n", named);
	} else {
		printf("wrote %s\n", temp);
	}
	printf("id:   %" PRIu64 "\nroot: %s\n", id, hex);
	return 0;
}

/* A pack file kept as it is. */
static int do_sticker_add(const char *path) {
	char full[PATH_MAX];
	if (!path || !fzn_rpc_realpath(path, full)) {
		say("sticker-add requires --file PACK\n");
		return 2;
	}
	uint8_t root[32];
	if (fzn_rpc_sticker_file_keep(&g_call, full, strlen(full), root, NULL) != FZN_RPC_OK) {
		say("%s: %s\n", path, g_call.error);
		return 1;
	}
	char hex[65];
	fzn_hex_encode(root, 32, hex);
	printf("kept: %s\n", hex);
	return 0;
}

/*
 * Peers whose clocks disagree with this node's (sec 717). Said
 * positively when there are none, which is the ordinary state.
 */
static int do_clock_show(void) {
	/* The estate's verdict on this node's own clock (sec 719): an
	 * older node has none, which is said rather than failed on. */
	fzn_rpc_clock_estate_t e;
	if (fzn_rpc_clock_get(&g_call, &e) == FZN_RPC_OK) {
		static const char *const states[] = {"right", "WRONG", "unsure"};
		const long long ms = (long long)e.offset_ms;
		printf("this node's clock: %s, %lld ms %s the estate's, %u other device(s) measured\n",
		       states[e.state], ms < 0 ? -ms : ms, ms > 0 ? "behind" : "ahead of", e.devices);
	} else {
		printf("this node's clock: no estate time (%s)\n", g_call.error);
	}
	fzn_rpc_clock_list_t l;
	if (fzn_rpc_clock_list(&g_call, &l) != FZN_RPC_OK) {
		say("%s\n", g_call.error);
		fzn_rpc_clock_list_release(&l);
		return 1;
	}
	if (l.count == 0) printf("no clock disagrees with this node's\n");
	for (size_t i = 0; i < l.count; i++) {
		const fzn_rpc_clock_row_t *r = &l.rows[i];
		print_hex(r->key, sizeof r->key);
		printf("  %-6s %llu s  seen ", r->ahead ? "ahead" : "behind", (unsigned long long)r->seconds);
		print_timestamp(r->at);
		printf("\n");
	}
	fzn_rpc_clock_list_release(&l);
	return 0;
}

static int do_sticker_list(void) {
	fzn_rpc_sticker_packs_t all;
	if (fzn_rpc_sticker_list(&g_call, &all) != FZN_RPC_OK) {
		fzn_rpc_sticker_packs_release(&all);
		say("could not read your saved collections\n");
		return 1;
	}
	/* Said positively: an empty collection is the ordinary starting state,
	 * not a broken command. */
	if (all.count == 0) printf("you have saved no sticker collections\n");
	for (size_t i = 0; i < all.count; i++) {
		const fzn_rpc_sticker_list_entry_t *e = &all.entries[i];
		char nsafe[2 * FZN_RPC_PEER_TEXT_MAX + 1];
		printf("%-24s ",
		       e->name_len ? fzn_rpc_tty_escape(e->name, e->name_len, nsafe, sizeof nsafe) : "(unnamed)");
		print_hex(e->root, sizeof(e->root));
		printf("  saved ");
		print_timestamp(e->saved_at);
		printf("\n");
	}
	fzn_rpc_sticker_packs_release(&all);
	return 0;
}

/*
 * Sending a sticker from a collection this user has saved. A sticker send IS
 * a message send -- fuzzypickles section 15's whole point -- so it inherits the outbox, the
 * retry and the acknowledgements by being one, not by being told to behave
 * like one.
 *
 * THE NODE WRITES THE REFERENCE, `fzn:` with the pack's length (fuzznet sec
 * 680), and grants the pack as the line goes out. The sender's words, for a
 * sticker that carries them, go in the node's reference (sec 830);
 * the node refuses them for a sticker with no text box, in its words.
 *
 * The DESCRIPTION comes from the pack's manifest and is never typed. fuzzypickles section 15
 * makes it required and differentiating because it is the terminal
 * fallback, the accessibility text and what search runs over; a hand-typed
 * one would be none of those reliably, and would differ between two people
 * sending the same sticker.
 */
/* To a peer by --to, or to a group by --to-group, as the window sends a
 * sticker to either: a group's goes as a group line, which grants the pack
 * to its members as a peer's does to the peer. */
static int do_sticker_send(const char *to, const char *to_group, const char *root_hex, uint64_t id,
                           const char *words) {
	uint8_t root[FZN_RPC_BLOB_HASH_LEN];
	if (!to == !to_group || !root_hex || hex_decode(root_hex, root, sizeof(root)) != 0) {
		say("sticker-send requires --to NAME or --to-group NAME, and --root HEX\n");
		return 2;
	}

	/* A sticker with a box will not go without its words: the node lists
	 * each sticker's limit (sec 841) and holds words to it, but a
	 * send with none is the sender's to stop. A list that cannot be read
	 * leaves the send to the node. */
	static fzn_rpc_node_sticker_items_resp_t items;
	if (!(words && *words) &&
	    fzn_rpc_sticker_items(&g_call, root_hex, strlen(root_hex), &items) == FZN_RPC_OK)
		for (size_t i = 0; i < items.count; i++)
			if (items.entries[i].id == id && items.entries[i].text_limit > 0) {
				say(
				        "that sticker takes your words: give --text WORDS (up to %u "
				        "characters)\n",
				        (unsigned)items.entries[i].text_limit);
				return 2;
			}
	char text[FZN_STICKER_REF_MAX + 64];
	size_t text_len = 0;
	const int asked = words && *words
	                      ? fzn_rpc_sticker_reference_words(&g_call, root_hex, strlen(root_hex), id,
	                                                         words, strlen(words), text, sizeof text,
	                                                         &text_len)
	                      : fzn_rpc_sticker_reference(&g_call, root_hex, strlen(root_hex), id, text,
	                                                   sizeof text, &text_len);
	if (asked != FZN_RPC_OK ||
	    (to_group ? fzn_rpc_group_send(&g_call, to_group, strlen(to_group), text, text_len)
	              : fzn_rpc_message_send(&g_call, to, strlen(to), text, text_len)) != FZN_RPC_OK) {
		say("%s\n", g_call.error);
		return 1;
	}
	const char *said = NULL;
	size_t said_len = 0;
	if (fzn_rpc_sticker_items(&g_call, root_hex, strlen(root_hex), &items) == FZN_RPC_OK)
		for (size_t i = 0; i < items.count && !said; i++)
			if (items.entries[i].id == id) {
				said = items.entries[i].description;
				said_len = items.entries[i].description_len;
			}
	char dsafe[2 * FZN_RPC_PEER_TEXT_MAX + 1];
	if (said)
		printf("sent: %s\n", fzn_rpc_tty_escape(said, said_len, dsafe, sizeof dsafe));
	else
		printf("sent sticker %" PRIu64 "\n", id);
	return 0;
}

/* WHETHER A FILE's KIND IS THE ONE ASKED, sec 2016: the whole kind, or
 * where no '/' was given its first part, case aside as MIME types are. */
static int kind_is(const char *kind, size_t kind_len, const char *asked) {
	const size_t n = strlen(asked);
	if (kind_len == n) return strncasecmp(kind, asked, n) == 0;
	return !strchr(asked, '/') && kind_len > n && kind[n] == '/' && strncasecmp(kind, asked, n) == 0;
}

/* library-list: the whole listing, however many pages it took; with
 * --kind, the files of that kind alone. Taken and not used before sec
 * 2016, so `--kind audio` listed every file. */
/*
 * IS EVERYTHING SAFE, sec 2205: a server with no screen was asked file by file, and a file on
 * one device alone looked like any other. A device taken out of the estate has none.
 */
static int host_named(const char *cmd, const char *said, uint8_t key[32]);
/* THE DEVICE THAT ALONE HAS A FILE, sec 2215: its name, for the first eight bytes of its key. */
struct sole_names {
	struct sole_name {
		uint8_t host[8];
		char name[33];
	} *of;
	size_t n, room;
};
static void sole_name_one(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	struct sole_names *s = ctx;
	if (s->n == s->room) {
		const size_t room = s->room ? 2 * s->room : 16;
		struct sole_name *more = realloc(s->of, room * sizeof *more);
		if (!more) return;
		s->of = more;
		s->room = room;
	}
	memcpy(s->of[s->n].host, e->host_pubkey, 8);
	(void)snprintf(s->of[s->n++].name, sizeof s->of->name, "%.*s", (int)e->name_len, e->name);
}
static int sole_order(const void *a, const void *b) {
	return memcmp(((const fzn_rpc_library_sole_entry_t *)a)->root, ((const fzn_rpc_library_sole_entry_t *)b)->root, 32);
}

static int do_library_copies(const char *of) {
	static fzn_rpc_library_list_all_t all;
	const int rc = fzn_rpc_library_list(&g_call, &all);
	size_t alone = 0, nowhere = 0, its = 0;
	uint8_t host[32];
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (of && !host_named("library-copies", of, host)) return 2;
	fzn_rpc_library_sole_t sole = { NULL, 0, 0 };
	struct sole_names names = { NULL, 0, 0 };
	/* A HOST FROM BEFORE cannot say which: said as till now, unless that is what was asked. */
	const int sole_rc = fzn_rpc_library_sole(&g_call, &sole);
	if (of && sole_rc != FZN_RPC_OK) {
		fzn_rpc_library_list_release(&all);
		(void)call_failed(sole_rc);
		return 2;
	}
	if (sole.count) {
		qsort(sole.entries, sole.count, sizeof *sole.entries, sole_order);
		(void)fzn_rpc_siblings_each(&g_call, sole_name_one, &names);
	}
	for (size_t i = 0; i < all.count; i++) {
		const fzn_rpc_library_list_entry_t *e = &all.entries[i];
		char safe_name[2 * 256 + 1];
		if (e->holders > 1) continue;
		fzn_rpc_library_sole_entry_t key;
		memcpy(key.root, e->root, sizeof key.root);
		const fzn_rpc_library_sole_entry_t *s = sole.count ? bsearch(&key, sole.entries, sole.count, sizeof key, sole_order)
		                                                   : NULL;
		if (of && (!s || memcmp(s->host, host, 8) != 0)) continue;
		its++;
		const char *where = !e->holders ? "nowhere" : e->held_here ? "here" : "remote";
		for (size_t k = 0; s && !e->held_here && k < names.n; k++)
			if (memcmp(names.of[k].host, s->host, 8) == 0 && names.of[k].name[0]) where = names.of[k].name;
		char safe_where[2 * 33 + 1];
		alone += e->holders == 1;
		nowhere += e->holders == 0;
		printf("%-7s %-40s  ", fzn_rpc_tty_escape(where, strlen(where), safe_where, sizeof safe_where),
		       e->unreadable ? "(a newer host wrote this)"
		       : e->name_len ? fzn_rpc_tty_escape(e->name, e->name_len, safe_name, sizeof safe_name)
		                     : "(unnamed)");
		print_hex(e->root, sizeof e->root);
		printf("\n");
	}
	const size_t files = all.count;
	fzn_rpc_library_list_release(&all);
	fzn_rpc_library_sole_release(&sole);
	free(names.of);
	if (of) {
		cli_safe_t n;
		if (its) printf("%zu of %zu files are on %s alone, and would be lost with it\n", its, files, cli_safe(of, &n));
		else printf("nothing is on %s alone, of %zu files\n", cli_safe(of, &n), files);
		return its ? 1 : 0;
	}
	if (!files) printf("the library is empty\n");
	else if (!alone && !nowhere) printf("each of the %zu files is on two devices or more\n", files);
	else printf("%zu of %zu files on one device alone, %zu on none\n", alone, files, nowhere);
	return alone || nowhere ? 1 : 0;
}

static int print_job(void *ctx, const fzn_rpc_job_t *j) {
	char what[2 * sizeof j->what + 1], kind[2 * sizeof j->kind + 1], unit[2 * sizeof j->unit + 1];
	(*(size_t *)ctx)++;
	printf("%-10s ", fzn_rpc_tty_escape(j->kind, strlen(j->kind), kind, sizeof kind));
	fzn_rpc_tty_escape(j->unit, strlen(j->unit), unit, sizeof unit);
	if (j->total)
		printf("%llu of %llu %s", (unsigned long long)j->done, (unsigned long long)j->total, unit);
	else
		printf("%llu %s", (unsigned long long)j->done, unit);
	printf("  %s\n", fzn_rpc_tty_escape(j->what, strlen(j->what), what, sizeof what));
	return 1;
}

/* A HOST'S LONG WORK, sec 2205: only a window asked for it, and the server keeping everybody's
 * photographs has none. */
static int do_job_list(const char *of) {
	uint8_t host[32];
	size_t n = 0;
	if (of && !host_named("job-list", of, host)) return 1;
	const int rc = fzn_rpc_jobs(&g_call, of ? host : NULL, print_job, &n);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!n) printf("nothing that takes long is running\n");
	return 0;
}

static int do_library_list(const char *kind) {
	static fzn_rpc_library_list_all_t all;
	size_t listed = 0;
	if (kind && !*kind) {
		say("library-list --kind takes a kind, audio/ogg or audio\n");
		return 2;
	}
	const int rc = fzn_rpc_library_list(&g_call, &all);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* Every row's holders and size come with the listing (2026-11-09). */
	for (size_t i = 0; i < all.count; i++) {
		const fzn_rpc_library_list_entry_t *e = &all.entries[i];
		if (kind && (e->unreadable || !kind_is(e->kind, e->kind_len, kind))) continue;
		listed++;
		/*
		 * HERE OR ELSEWHERE, said plainly, because it is the one thing
		 * that decides whether playing this costs a transfer. The holder
		 * count is fuzzypickles sec 24's availability metadata, and it is a count of
		 * CLAIMS -- what each host said about itself, not a measurement
		 * taken now.
		 *
		 * ESCAPED, as library-show escapes the same two fields
		 * (fuzzypickles sec 137). The name is whatever was catalogued
		 * -- a file's name on disk can hold an escape character, and
		 * an entry can arrive from another of this user's hosts -- so
		 * printed raw it reached the terminal as control sequences:
		 * measured, an OSC title-set went straight through.
		 */
		char safe_name[2 * 256 + 1], safe_kind[2 * 64 + 1];
		printf("%s %-40s", e->held_here ? "here " : "remote",
		       e->unreadable ? "(a newer host wrote this)"
		       : e->name_len ? fzn_rpc_tty_escape(e->name, e->name_len, safe_name, sizeof safe_name)
		                     : "(unnamed)");
		printf("  %u host%s", (unsigned)e->holders, e->holders == 1 ? "" : "s");
		if (e->kind_len)
			printf("  %s", fzn_rpc_tty_escape(e->kind, e->kind_len, safe_kind, sizeof safe_kind));
		printf("  ");
		print_hex(e->root, sizeof e->root);
		printf("\n");
	}
	if (all.count == 0)
		printf("the library is empty\n");
	else if (!listed) {
		char safe[2 * 64 + 1];
		printf("no file of kind %s, of %zu in the library\n", fzn_rpc_tty_escape(kind, strlen(kind), safe, sizeof safe),
		       all.count);
	}
	return 0;
}

/* Escaped for the terminal: the words are other hosts' and other people's
 * (library-list, fuzzypickles sec 137). `fallback` where nothing was said. */
static const char *said(const char *s, const char *fallback, char *out, size_t cap) {
	return *s ? fzn_rpc_tty_escape(s, strlen(s), out, cap) : fallback;
}

/*
 * music-list: fuzznet's music catalogue (sec 1449), what the window's
 * Music page shows, a line a track under a line an album: "ALBUM -- BY
 * (YEAR)", then "here|remote  N. TITLE  LENGTH  ROOT", the artist added
 * where it is not the album's, and tempo and key where heard. Play one
 * with library-play --root.
 */
static int do_music_list(const char *root_hex) {
	static fzn_rpc_music_list_t list;
	uint8_t root[32];
	/* ONE TUNE BY --root, sec 1725: its line alone, asked of the node by
	 * its root rather than found in the whole catalogue. */
	if (root_hex && hex_decode(root_hex, root, sizeof(root)) != 0) {
		say("music-list --root takes a file's root, 64 hex chars\n");
		return 2;
	}
	const int rc = root_hex ? fzn_rpc_music_one(&g_call, root, &list) : fzn_rpc_music_list(&g_call, &list);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* NONE TO SORT, NO ARRAY TO HAND qsort, sec 2065: an empty answer leaves
	 * the entries null, and qsort's array is declared never null -- the
	 * sanitized build stopped there on a root nothing names. */
	if (list.count) qsort(list.entries, list.count, sizeof list.entries[0], music_order);
	char a[2 * 256 + 1], b[2 * 256 + 1], len[24];
	const fzn_rpc_music_entry_t *last = NULL;
	for (size_t i = 0; i < list.count; i++) {
		const fzn_rpc_music_entry_t *e = &list.entries[i];
		if (!last || strcmp(album_by(last), album_by(e)) || strcmp(last->album, e->album)) {
			printf("%s -- %s", said(e->album, "(no album)", a, sizeof a),
			       said(album_by(e), "(no artist)", b, sizeof b));
			if (e->year) printf(" (%u)", (unsigned)e->year);
			printf("\n");
		}
		last = e;
		printf("  %s ", e->held_here ? "here  " : "remote");
		if (e->track) printf("%2u. ", (unsigned)e->track);
		else printf("    ");
		printf("%s", said(e->title, e->name[0] ? e->name : "(untitled)", a, sizeof a));
		if (e->artist[0] && strcmp(e->artist, album_by(e)))
			printf(" -- %s", said(e->artist, "", b, sizeof b));
		printf("  %s", say_length(e->duration_ms, len, sizeof len));
		if (e->bpm[0]) printf("  %s bpm", said(e->bpm, "", b, sizeof b));
		if (e->key[0]) printf("  %s", said(e->key, "", b, sizeof b));
		printf("  ");
		print_hex(e->root, sizeof e->root);
		printf("\n");
	}
	if (list.count == 0) printf(root_hex ? "that file is not music in the library\n" : "no music in the library\n");
	fzn_rpc_music_list_release(&list);
	return 0;
}

/*
 * photo-list: fuzznet's photo catalogue (sec 1450): each photograph,
 * or a phone's video, by when it was taken -- "here|remote  TAKEN  WxH
 * NAME", then the camera, a video's length and where it was taken, as
 * said, and its root.
 */
static int do_photo_list(void) {
	static fzn_rpc_photo_list_t list;
	const int rc = fzn_rpc_photo_list(&g_call, &list);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (list.count) qsort(list.entries, list.count, sizeof list.entries[0], photo_order);
	char a[2 * 256 + 1], len[24];
	for (size_t i = 0; i < list.count; i++) {
		const fzn_rpc_photo_entry_t *e = &list.entries[i];
		printf("%s %-19s", e->held_here ? "here  " : "remote", said(e->taken, "-", a, sizeof a));
		if (e->width && e->height) printf("  %ux%u", (unsigned)e->width, (unsigned)e->height);
		printf("  %s", said(e->name, "(unnamed)", a, sizeof a));
		if (e->camera[0]) printf("  %s", said(e->camera, "", a, sizeof a));
		if (e->video) printf("  video %s", say_length(e->duration_ms, len, sizeof len));
		if (e->place)
			printf("  at %.5f,%.5f", e->latitude_e7 / 1e7, e->longitude_e7 / 1e7);
		printf("  ");
		print_hex(e->root, sizeof e->root);
		printf("\n");
	}
	if (list.count == 0) printf("no photographs in the library\n");
	fzn_rpc_photo_list_release(&list);
	return 0;
}

/*
 * library-read-tags: a library catalogued before files were read for what
 * they say of themselves (sec 1447), read now, a page a request
 * until every held file has been. A page that does not move on ends it.
 */
static int do_library_read_tags(void) {
	uint32_t from = 0, total = 0, learned = 0;
	do {
		uint32_t next = 0, asserted = 0;
		const int rc = fzn_rpc_library_read_tags(&g_call, from, &next, &total, &asserted);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		learned += asserted;
		if (next <= from) break;
		from = next;
	} while (from < total);
	printf("read %u file%s, %u name%s learned\n", (unsigned)from, from == 1 ? "" : "s",
	       (unsigned)learned, learned == 1 ? "" : "s");
	return 0;
}

/*
 * library-duplicates, sec 1704: every group, a line each -- how it was found
 * (recording, sound or looks), then each copy's root, the copy that trumps
 * first -- and how many there are.
 */
static int say_duplicates(void *ctx, const char *how, const uint8_t (*roots)[FZN_RPC_BLOB_HASH_LEN], size_t n) {
	(void)ctx;
	printf("%s", how);
	for (size_t i = 0; i < n; i++) {
		char hex[2 * FZN_RPC_BLOB_HASH_LEN + 1];
		for (size_t k = 0; k < FZN_RPC_BLOB_HASH_LEN; k++) snprintf(hex + 2 * k, 3, "%02x", roots[i][k]);
		printf(" %s", hex);
	}
	printf("\n");
	return 1;
}

static int do_library_duplicates(void) {
	size_t from = 0, total = 0;
	do {
		size_t next = 0;
		const int rc = fzn_rpc_library_duplicates(&g_call, from, &total, &next, say_duplicates, NULL);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (next <= from) break;
		from = next;
	} while (from < total);
	printf("%zu group%s of duplicates\n", total, total == 1 ? "" : "s");
	return 0;
}

/*
 * Sending an arbitrary file to one peer (fuzzypickles sec 11): blob-add the
 * file, name the result in an ordinary message, done. fuzzypickles sec 11 settles that
 * stickers, file transfer and the global store are one mechanism, and this
 * is that mechanism used one-to-one.
 *
 * PRIVATE TIER, unlike a sticker pack. The public tier buys dedup, and its
 * cost is that somebody holding a candidate file can confirm this host serves
 * it. For art meant to be seen by everyone that is no cost at all; for the
 * file a person is sending to one other person it is the whole question.
 * Anybody who wants the dedup can `blob-add` themselves and send the
 * reference by hand.
 *
 * THE SIZE COMES FROM THE NODE'S OWN ACCOUNTING, not from a stat() here:
 * blob-add answers with the byte length it actually stored, so the number
 * said is the number the transfer will move rather than a second measurement
 * that could disagree with it.
 */
/* WHEN, sec 2186: `HH:MM`, the next time it is that here; `YYYY-MM-DD HH:MM`; `+N` and m, h or
 * d. 1 and `*ms`, or 0 with why said. */
static int when_of(const char *text, uint64_t *ms) {
	const time_t now = time(NULL);
	struct tm day, had;
	int year, month, dom, hour, minute, used = 0;
	unsigned long n;
	char unit;
	time_t at;
	if (!localtime_r(&now, &day)) return 0;
	day.tm_sec = 0;
	if (sscanf(text, "+%5lu%c%n", &n, &unit, &used) == 2 && !text[used] && n && strchr("mhd", unit)) {
		*ms = ((uint64_t)now + (uint64_t)n * (unit == 'm' ? 60u : unit == 'h' ? 3600u : 86400u)) * 1000u;
		return 1;
	}
	if (sscanf(text, "%4d-%2d-%2d%*1[ T]%2d:%2d%n", &year, &month, &dom, &hour, &minute, &used) == 5 && !text[used]) {
		day.tm_year = year - 1900;
		day.tm_mon = month - 1;
		day.tm_mday = dom;
	} else if (!(used = 0) && sscanf(text, "%2d:%2d%n", &hour, &minute, &used) == 2 && !text[used]) {
		if (hour < day.tm_hour || (hour == day.tm_hour && minute <= day.tm_min)) day.tm_mday++;
		year = 0;
	} else {
		say("--later takes 18:30, \"2027-01-04 08:00\", or +90m, +2h, +3d\n");
		return 0;
	}
	day.tm_hour = hour;
	day.tm_min = minute;
	day.tm_isdst = -1;
	had = day;
	at = mktime(&day);
	/* THE 31st OF APRIL, or 25:00, which mktime makes another time. */
	if (at == (time_t)-1 || day.tm_min != had.tm_min || hour > 23 ||
	    (year && (day.tm_mday != had.tm_mday || day.tm_mon != had.tm_mon))) {
		say("%s is no time there is\n", text);
		return 0;
	}
	if (at <= now) {
		say("%s is past\n", text);
		return 0;
	}
	*ms = (uint64_t)at * 1000u;
	return 1;
}

/* A TIME OF THIS MACHINE'S ZONE, `Mon 4 Jan 2027 08:00`. */
static const char *when_said(uint64_t ms, char out[64]) {
	const time_t at = (time_t)(ms / 1000u);
	struct tm t;
	if (!localtime_r(&at, &t) || !strftime(out, 64, "%a %e %b %Y %H:%M", &t)) snprintf(out, 64, "%llu", (unsigned long long)ms / 1000u);
	return out;
}

/* SENT, or waiting and until when: what is said of a line taken. */
static void sent_said(const char *sent) {
	char when[64];
	if (g_call.later_ms) printf("waits until %s, and goes then from whichever of your devices is on (message-later)\n", when_said(g_call.later_ms, when));
	else printf("%s\n", sent);
}

/* To a peer by --to, or to a group by --to-group (the word notes-share and
 * blob-share use), as the window sends one to either: the node grants the
 * file to whoever the line goes to. */
static int names_marked(const char *group, const char *words, char *out, size_t cap, size_t *n);

static int do_file_send(const char *to, const char *group, const char *path, const char *text, int whole) {
	if (!to == !group || !path) {
		say("file-send requires --to NAME or --to-group NAME, and --file PATH\n");
		return 2;
	}
	const int is_group = group != NULL;
	if (is_group) to = group;
	if (!length_in(path, 1, FZN_RPC_BLOB_PATH_MAX)) {
		say("path is empty or too long\n");
		return 1;
	}
	/* WITH WORDS, sec 2290, whom they name marked as in any line: too long for a file said
	 * before anything is stored. */
	char words[FZN_RPC_PEER_TEXT_MAX + 1] = "";
	size_t words_len = 0;
	if (text && length_in(text, 1, FZN_RPC_PEER_TEXT_MAX) && names_marked(group, text, words, sizeof words, &words_len)) return 1;
	if (text && *text && (!words_len || words_len > FZN_ATTACHMENT_WORDS_MAX)) {
		say("a file goes with at most %u bytes of words, and those are %zu%s: nothing was sent\n", FZN_ATTACHMENT_WORDS_MAX,
		    words_len ? words_len : strlen(text), words_len > strlen(text) ? " with whom they name" : "");
		return 1;
	}
	/* THE FILE ITSELF, said as what is wrong with it before the node is
	 * asked, whose "could not store" said nothing of why (sec 1982). */
	struct stat st;
	if (stat(path, &st) != 0) {
		say("%s: %s\n", path, strerror(errno));
		return 1;
	}
	if (!S_ISREG(st.st_mode)) {
		say("%s is %s: one file is sent at a time\n", path, S_ISDIR(st.st_mode) ? "a directory" : "not a file");
		return 1;
	}
	static fzn_rpc_blob_add_resp_t added;
	/* WHAT IS SENT SAYS NOTHING OF WHERE (secs 1773, 1779), and a photograph
	 * past a screen is drawn smaller unless --whole (sec 1794), as the window
	 * sends: a copy, named as the file is, gone once the node has it. */
	char clean[PATH_MAX];
	const char *why = NULL;
	if (fzn_media_sent_copy(path, whole, clean, sizeof clean, NULL, &why) < 0) {
		say("%s was not sent: %s\n", path, why ? why : "where it was taken could not be taken out");
		return 1;
	}
	const char *from = clean[0] ? clean : path;
	const int stored = blob_add_stepped(from, FZN_RPC_BLOB_TIER_PRIVATE, &added);
	fzn_media_placeless_free(clean);
	if (stored != FZN_RPC_OK) {
		say("could not store %s: %s\n", path, g_call.error[0] ? g_call.error : fzn_rpc_err_str(stored));
		return 1;
	}

	/* The name is the last path component and nothing else: what the sender
	 * had it filed under is their business, and a directory in the token
	 * would be a path in somebody else's save dialog. */
	const char *base = strrchr(path, '/');
	base = base ? base + 1 : path;

	fzn_attachment_t ref;
	memset(&ref, 0, sizeof(ref));
	memcpy(ref.root, added.root, sizeof(ref.root));
	memcpy(ref.key, added.key, sizeof(ref.key));
	ref.size = added.byte_len;
	/* WHAT HIDES HOW THE NAME ENDS TAKEN OUT, as the window sends it (secs
	 * 2071, 2086): a direction mark or an override, and what draws nothing,
	 * which a reference refuses to carry. Said in what is reported sent. */
	unsigned char shown[PATH_MAX];
	const size_t shown_len = fzn_text_unhidden((const unsigned char *)base, strlen(base), shown, sizeof shown);
	const int unhidden = shown_len != (size_t)-1 && shown_len != strlen(base);
	const char *named = unhidden ? (const char *)shown : base;
	const size_t named_len = unhidden ? shown_len : strlen(base);
	/* PAST 64 BYTES, SHORTENED as the window shortens it (sec 2106): the end of the stem,
	 * whole characters, the extension kept; said below, as what hid is. */
	const size_t fitted = fzn_attachment_name_fit(named, named_len, FZN_ATTACHMENT_NAME_MAX, ref.name, sizeof(ref.name));
	if (fitted == (size_t)-1) {
		say("\"%s\" is not a name a reference can carry -- no separators, no "
		    "leading dot, no control characters\n", base);
		return 1;
	}
	ref.name_len = fitted;
	const int shortened = fitted != named_len;

	/* Checked as a reference would be, though the node writes the one that
	 * goes out: a name no reference can carry is the sender's to fix. */
	char checked[FZN_ATTACHMENT_REF_MAX + 1];
	size_t checked_len = 0;
	if (!fzn_attachment_format(&ref, checked, sizeof(checked), &checked_len)) {
		say("\"%s\" is not a name a reference can carry -- no separators, no "
		                 "leading dot, no control characters\n",
		        base);
		return 1;
	}

	/* THE NODE WRITES THE REFERENCE AND GRANTS THE FILE to the conversation
	 * as the line goes out (sec 794). */
	const int rc = fzn_rpc_message_attach_words(&g_call, to, strlen(to), is_group, added.root, ref.name, ref.name_len, words,
	                                            words_len, NULL);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	if (g_call.later_ms) sent_said("");
	printf("%s %s (%llu bytes) to %s%s%s%s%s%s\n", g_call.later_ms ? "it is" : "sent", cli_safe(ref.name, &n), (unsigned long long)ref.size,
	       is_group ? "the group " : "", to, words_len ? ", with your words" : "", clean[0] ? ", without where it was taken" : "",
	       unhidden ? ", its name without what hid how it ends" : "", shortened ? ", its name shortened to fit" : "");
	return 0;
}

/*
 * The other end: fetch what a reference names and write it out.
 *
 * DELIBERATELY AN ACT, NOT A SWEEP. A sticker is fetched the moment it
 * arrives, because a conversation with a hole in it cannot be read; a file is
 * not, because it can be a gigabyte and pulling every file anybody sends
 * would spend the recipient's disk and bandwidth on their behalf. The size in
 * the reference is what makes that a decision somebody can take.
 *
 * THE NODE CHOOSES WHOM TO FETCH FROM, by the whole reference: a token that
 * named a host would let a sender point a recipient's fetch at any host it
 * liked, and a contact on a node may have no address on file.
 */
static int do_file_save(const char *ref_text, const char *out_path) {
	if (!ref_text || !out_path) {
		say("file-save requires --ref TEXT and --out PATH\n");
		return 2;
	}
	/* A FILE ALREADY THERE is kept: said before anything is fetched, where
	 * the node's refusal to write over it read "could not write" (sec 1982). */
	struct stat there;
	if (stat(out_path, &there) == 0) {
		say("%s is there already: file-save writes a new file, so name another\n", out_path);
		return 1;
	}
	fzn_attachment_t ref;
	memset(&ref, 0, sizeof(ref));
	if (!fzn_attachment_parse(ref_text, strlen(ref_text), &ref)) {
		/* AS inbox SHOWS IT, sec 1983: the reference without the name
		 * after it, which is then the file's name it is saved as. */
		char whole[FZN_ATTACHMENT_REF_MAX + 1];
		const char *base = strrchr(out_path, '/');
		base = base && base[1] ? base + 1 : out_path;
		const int n = snprintf(whole, sizeof whole, "%s %s", ref_text, base);
		if (strchr(ref_text, ' ') || n < 0 || (size_t)n >= sizeof whole
		    || (!fzn_attachment_parse(whole, (size_t)n, &ref)
		        && (snprintf(whole, sizeof whole, "%s file", ref_text) < 0
		            || !fzn_attachment_parse(whole, strlen(whole), &ref)))) {
			say("that is not a file reference: --ref takes fzn:file/... as inbox shows it\n");
			return 2;
		}
	}

	static fzn_rpc_blob_fetch_resp_t started;
	if (fzn_rpc_blob_fetch_ref(&g_call, ref.root, ref.key, ref.size, &started) != FZN_RPC_OK) {
		say("could not start fetching it: %s\n", g_call.error);
		return 1;
	}

	/*
	 * blob-fetch returns once STARTED, so this waits. Bounded, and the bound
	 * is reported as what it is -- a wait that gave up, not a file that does
	 * not exist. fuzzypickles sec 14 is emphatic that a negative result from a timed wait
	 * is a claim about the timeout.
	 */
	static const int wait_seconds = 60;
	int complete = 0;
	for (int elapsed = 0; elapsed < wait_seconds; elapsed++) {
		static fzn_rpc_blob_status_resp_t st;
		if (fzn_rpc_blob_status(&g_call, ref.root, &st) != FZN_RPC_OK) {
			say("could not read the transfer's progress\n");
			return 1;
		}
		if (st.complete) {
			complete = 1;
			break;
		}
		sleep(1);
	}
	if (!complete) {
		say("%s has not arrived within %d seconds -- it may still be coming, "
		                 "watch `blob-status --root ...`\n",
		        ref.name, wait_seconds);
		return 1;
	}

	static fzn_rpc_blob_export_resp_t written;
	if (fzn_rpc_blob_export(&g_call, ref.root, ref.key, out_path, strlen(out_path), &written) !=
	    FZN_RPC_OK) {
		say("could not write %s: %s\n", out_path, g_call.error[0] ? g_call.error : "the node refused");
		return 1;
	}
	cli_safe_t n;
	printf("saved %s to %s\n", cli_safe(ref.name, &n), out_path);
	return 0;
}

/* Every option, parsed once. ONE handler per name, interpreted per command:
 * --to is a contact to message-send and a host key to cap-grant, --id a
 * sticker to sticker-send and a note to notes-edit, --type a capability to
 * cap-grant and a note's kind to notes-add. A second handler for a name is
 * either shadowed by the first or shadows it, and both happened here. */
typedef struct cli_opts {
	const char *code;
	const char *node_socket;
	const char *at; /* another machine of this user's, sec 1834 */
	const char *later; /* when a line is to go, sec 2186 */
	const char *audience, *carries; /* a login's, sec 1745 */
	const char *name, *address, *to, *to_group, *text, *title, *id, *root, *key, *value;
	const char *if_current, *instance, *type, *duration, *parent, *labels, *from, *from_group;
	const char *file, *out, *ref, *peer, *group, *host, *origin, *kind, *size, *offset;
	const char *card, *propose_name, *request_blob;
	const char *approval_blob, *chain_blob, *identity;
	const char *lat, *lon, *accuracy, *altitude;
	int backfill, trash, untrash, private_tier, fetch, public_tier, ids, whole;
	int share_enable, share_given;
	uint8_t precision;
	const uint8_t *items; /* notes-add --item, as fuzzypickles sec 22's item sequence */
	size_t items_len;     /* 0 = no --item was given */
	const char **import_paths; /* every path sticker-import was given */
	size_t import_count;
	const char *poll_option[FZN_MESSAGE_POLL_OPTIONS_MAX]; /* message-poll's, in their order */
	size_t poll_options;
	int several;
	const char *choice;
	const char *earlier, *rule, *subject;
	const char *index; /* notes-part: which attachment, as notes-show numbers them */
	const char *row;   /* notes-show, -keep and -edit: which version, sec 2023 */
	const char *seconds, *start; /* notes-alarm-put-off, notes-skip, notes-detach, notes-split */
	const char *every;           /* hostup-hold: a hold again each period */
	int dismiss;
	int off; /* metered-now: to wait after all */
	int here; /* message-mute's, on this device alone: sec 2180 */
	const char *hours, *days; /* quiet-hours', sec 2288 */
	int force, estate; /* retention-add past the estate's bounds, and the estate's rules: sec 2069;
	                    * rule-load: every host of the estate, summed (sec 2068) */
	int help; /* --help after a command: its lines alone, sec 1982 */
} cli_opts_t;

/* WHAT IS SENT NEXT WAITS, where --later says so: 1, or 0 with why said. */
static int later_wanted(const cli_opts_t *o) {
	uint64_t ms = 0;
	if (!o->later) return 1;
	if (!when_of(o->later, &ms)) return 0;
	fzn_rpc_send_later(&g_call, ms);
	return 1;
}

/* --row N, a note's version from 0 as notes-list numbers them (sec 2023):
 * -1 where it is not given; said and refused where it is not a number. */
static int parse_row(const cli_opts_t *o, int *row) {
	unsigned long long v = 0;
	*row = -1;
	if (!o->row) return 0;
	if (parse_count(o->row, 65533u, &v) != 0) {
		say("--row takes a version's number, from 0, as notes-list prints it\n");
		return -1;
	}
	*row = (int)v;
	return 0;
}

/*
 * sync-load: what waits to cross and whether the rounds clear it (fuzznet sec
 * 966), and, when they do not, what to do -- the holder wants a person told
 * to write better rules. Exit 1 on a verdict other than ok, so a script can
 * watch for it.
 */
static int do_sync_load(void) {
	static fzn_rpc_sync_load_t v;
	const int rc = fzn_rpc_sync_load(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("sync load %llu%%, %s\n", (unsigned long long)v.load_pct, v.verdict);
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_sync_queue_t *q = &v.queues[i];
		printf("  %-12s now %llu, peak %llu, mean %llu, %s\n", q->name, (unsigned long long)q->now,
		       (unsigned long long)q->peak, (unsigned long long)q->mean, q->trend);
	}
	const char *advice = fzn_rpc_sync_load_advice(&v);
	if (advice) printf("%s\n", advice);
	return advice ? 1 : 0;
}

/*
 * rule-load: the load each rule makes (fuzznet sec 2068) -- here, on one host
 * by --host, or with --estate summed by id over this one and every host of
 * the estate, which one rule has the same id on. Heaviest first by the last
 * day's bytes.
 */
#define RULE_ROWS_MAX 512
static struct rule_sum {
	fzn_rpc_rule_load_t r;
	size_t hosts;
} g_rules[RULE_ROWS_MAX];
static size_t g_rule_count;

static int rule_add(void *ctx, const fzn_rpc_rule_load_t *r) {
	(void)ctx;
	for (size_t i = 0; i < g_rule_count; i++)
		if (!strcmp(g_rules[i].r.id, r->id)) {
			for (size_t k = 0; k < FZN_RPC_RULE_COUNTS; k++) {
				g_rules[i].r.day[k] += r->day[k];
				g_rules[i].r.hour[k] += r->hour[k];
				g_rules[i].r.total[k] += r->total[k];
			}
			/* A HOST THAT HOLDS THE RULE NAMES IT; one that only served it does not. */
			if (!g_rules[i].r.label[0] && r->label[0]) {
				memcpy(g_rules[i].r.label, r->label, sizeof r->label);
				memcpy(g_rules[i].r.cls, r->cls, sizeof r->cls);
			}
			g_rules[i].hosts++;
			return 1;
		}
	if (g_rule_count < RULE_ROWS_MAX) {
		g_rules[g_rule_count].r = *r;
		g_rules[g_rule_count++].hosts = 1;
	}
	return 1;
}

static uint64_t rule_weight(const fzn_rpc_rule_load_t *r) {
	return r->day[1] + r->day[2] + r->day[4] + r->day[5] + r->day[6];
}

static int rule_heavier(const void *a, const void *b) {
	const uint64_t x = rule_weight(&((const struct rule_sum *)a)->r), y = rule_weight(&((const struct rule_sum *)b)->r);
	return x == y ? strcmp(((const struct rule_sum *)a)->r.id, ((const struct rule_sum *)b)->r.id) : x > y ? -1 : 1;
}

static const char *rule_bytes(uint64_t n, char *out, size_t cap) {
	if (n >= 10ull * 1024 * 1024 * 1024) snprintf(out, cap, "%llu GiB", (unsigned long long)(n >> 30));
	else if (n >= 10ull * 1024 * 1024) snprintf(out, cap, "%llu MiB", (unsigned long long)(n >> 20));
	else if (n >= 10ull * 1024) snprintf(out, cap, "%llu KiB", (unsigned long long)(n >> 10));
	else snprintf(out, cap, "%llu B", (unsigned long long)n);
	return out;
}

static void rule_print(const char *when, const uint64_t v[FZN_RPC_RULE_COUNTS]) {
	char up[24], down[24], in[24], out[24], kept[24], gone[24];
	printf("  %s: asked %llu (%s out, %s in), served %llu (%s in, %s out), stored %s, pruned %s, %llu ms\n", when,
	       (unsigned long long)v[0], rule_bytes(v[1], up, sizeof up), rule_bytes(v[2], down, sizeof down),
	       (unsigned long long)v[3], rule_bytes(v[4], in, sizeof in), rule_bytes(v[5], out, sizeof out),
	       rule_bytes(v[6], kept, sizeof kept), rule_bytes(v[7], gone, sizeof gone),
	       (unsigned long long)(v[8] / 1000u));
}

/* THE ESTATE'S HOSTS, gathered whole before any is asked: a call made from
 * inside the listing's walk would read its answer off the listing's. */
static struct rule_hosts {
	uint8_t (*keys)[32];
	size_t n, cap;
	int short_of_room;
} g_rule_hosts;

static void rule_host(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	struct rule_hosts *h = ctx;
	if (h->n == h->cap) {
		const size_t cap = h->cap ? 2 * h->cap : 64;
		uint8_t (*more)[32] = realloc(h->keys, cap * sizeof *more);
		if (!more) {
			h->short_of_room = 1;
			return;
		}
		h->keys = more;
		h->cap = cap;
	}
	memcpy(h->keys[h->n++], e->host_pubkey, 32);
}

static int do_rule_load(const cli_opts_t *o) {
	uint8_t host[32];
	size_t total = 0, unreached = 0;
	int rc;
	if (o->estate && o->host) {
		say("rule-load takes --estate or --host KEY, not both\n");
		return 2;
	}
	if (o->host && (strlen(o->host) != 64 || hex_decode(o->host, host, sizeof host) != 0)) {
		say("rule-load --host takes a host's key, 64 hex\n");
		return 2;
	}
	g_rule_count = 0;
	rc = fzn_rpc_rule_load(&g_call, o->host ? host : NULL, rule_add, NULL, &total);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (o->estate) {
		g_rule_hosts.n = 0;
		rc = fzn_rpc_siblings_each(&g_call, rule_host, &g_rule_hosts);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (g_rule_hosts.short_of_room) say("no room to hold every host of the estate: the sums leave some out\n");
		for (size_t i = 0; i < g_rule_hosts.n; i++)
			if (fzn_rpc_rule_load(&g_call, g_rule_hosts.keys[i], rule_add, NULL, &total) != FZN_RPC_OK) unreached++;
	}
	qsort(g_rules, g_rule_count, sizeof g_rules[0], rule_heavier);
	if (!g_rule_count) printf("no rule has made any load%s yet\n", o->estate ? " on any host" : " here");
	for (size_t i = 0; i < g_rule_count; i++) {
		char label[4 * sizeof g_rules[i].r.label];
		fzn_rpc_tty_escape(g_rules[i].r.label, strlen(g_rules[i].r.label), label, sizeof label);
		printf("%s %s %s", g_rules[i].r.id, g_rules[i].r.cls, label[0] ? label : "(not held here)");
		if (o->estate) printf("  (on %zu host%s)", g_rules[i].hosts, g_rules[i].hosts == 1 ? "" : "s");
		printf("\n");
		rule_print("last day", g_rules[i].r.day);
		rule_print("last hour", g_rules[i].r.hour);
	}
	if (!o->estate && total > g_rule_count)
		printf("%zu more rule(s) counted there, lighter, did not fit one answer\n", total - g_rule_count);
	if (unreached) printf("%zu host(s) did not answer, and are not in these sums\n", unreached);
	return 0;
}

/* HOW LONG AGO, for a person: the largest whole unit. */
static const char *span_words(uint64_t s, char out[32]) {
	const uint64_t n = s >= 172800u ? s / 86400u : s >= 7200u ? s / 3600u : s >= 120u ? s / 60u : s;
	snprintf(out, 32, "%llu %s", (unsigned long long)n, s >= 172800u ? "days" : s >= 7200u ? "hours" : s >= 120u ? "min" : "s");
	return out;
}

/* WHETHER ALL IS WELL, sec 2198: on a machine with no screen, `status` is where it is asked. */
#define ANSWERS_S 180 /* as gui/estate_tree says "answering" */

typedef struct {
	size_t n, silent, alarms;
	int64_t longest; /* of the silent, -1 for one that never answered */
	char name[FZN_RPC_PEER_NAME_MAX + 1];
} well_t;

static void well_sibling(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	well_t *w = ctx;
	if (e->out || e->unlinked) return;
	w->n++;
	if (e->heard_s >= 0 && e->heard_s < ANSWERS_S) return;
	/* ONE THAT DID ANSWER ONCE is named first: it is what changed. */
	if (!w->silent++ || (e->heard_s >= 0 && w->longest < e->heard_s)) {
		w->longest = e->heard_s;
		snprintf(w->name, sizeof w->name, "%s", e->name);
	}
}

static void well_alarm(void *ctx, const fzn_rpc_alarm_t *a) { ((well_t *)ctx)->alarms += !a->seen && strcmp(a->level, "clear") != 0; }

static void say_whether_well(void) {
	well_t w;
	cli_safe_t sn;
	char span[32];
	memset(&w, 0, sizeof w);
	if (fzn_rpc_siblings_each(&g_call, well_sibling, &w) != FZN_RPC_OK) {
		fprintf(stderr, "your other devices could not be read: %s\n", g_call.error);
	} else if (w.n && !w.silent) {
		printf("devices:     %zu other%s, %s\n", w.n, w.n == 1 ? "" : "s", w.n == 1 ? "which answers" : "all of which answer");
	} else if (w.n) {
		printf("devices:     %zu other%s, %zu %s not answer: %s, ", w.n, w.n == 1 ? "" : "s", w.silent, w.silent == 1 ? "does" : "do",
		       cli_safe(w.name, &sn));
		if (w.longest < 0) printf("which never did");
		else printf("for %s", span_words((uint64_t)w.longest, span));
		printf("%s\n", w.silent > 1 ? ", and others (host-list)" : "");
	}
	if (fzn_rpc_alarm_list(&g_call, well_alarm, &w) != FZN_RPC_OK) fprintf(stderr, "the alarms could not be read: %s\n", g_call.error);
	else if (w.alarms) printf("alarms:      %zu to look at (alarm-list)\n", w.alarms);
	else printf("alarms:      none\n");
}

static int do_status(void) {
	static fzn_rpc_status_resp_t v;
	const int rc = fzn_rpc_status(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("user pubkey: ");
	print_hex(v.user_pubkey, sizeof(v.user_pubkey));
	printf("\nroot:        %s\n", v.is_root ? "yes" : "no");
	if (v.is_root && v.identity_created_at) {
		printf("identity:    ");
		print_timestamp(v.identity_created_at);
		printf("\n");
	}
	if (v.has_host) {
		cli_safe_t hn;
		printf("host name:   %s\n", cli_safe(v.host_name, &hn));
		printf("host pubkey: ");
		print_hex(v.host_pubkey, sizeof(v.host_pubkey));
		/* NOT KEPT by a node, and then nothing to say (sec 2198). */
		if (v.host_created_at) {
			printf("\nhost:        ");
			print_timestamp(v.host_created_at);
		}
		printf("\ncross-signed: %s\n", v.cross_signed ? "yes" : "no");
	} else {
		printf("host:        none\n");
	}
	say_whether_well();
	/*
	 * Only when there is something to say. A line reading "held: 0"
	 * on every status invocation would train the reader to skip
	 * exactly the line that matters on the day it is not zero.
	 */
	if (v.settle_pending > 0) {
		printf("replicating: %llu message(s) not yet on all of this user's storing hosts\n",
		        (unsigned long long)v.settle_pending);
	}
	if (v.outbox_held > 0) {
		printf("held:        %llu message(s) awaiting settlement",
		        (unsigned long long)v.outbox_held);
		if (v.outbox_delivered > 0) {
			printf(" (%llu delivered, waiting on the recipient's own hosts)",
			        (unsigned long long)v.outbox_delivered);
		}
		printf("\n");
	}
	/*
	 * Worded as a device of the reader's own rather than as a queue
	 * depth, because that is the action it implies and it is the one
	 * cause on this list they can do something about immediately.
	 */
	if (v.delegate_queued > 0) {
		printf("handed over: %llu message(s) waiting for another of your hosts to take "
		        "them\n",
		        (unsigned long long)v.delegate_queued);
	}
	/* Given up on, and not kept (fuzzypickles sec 204): say so, and to whom. */
	if (v.delegate_failed > 0) {
		printf("not delivered: %llu handed-over message(s) no host of yours could "
		       "take, the last to %.*s -- see the daemon log\n",
		       (unsigned long long)v.delegate_failed, (int)v.delegate_failed_last_len,
		       v.delegate_failed_last);
	}
	return 0;
}

static int do_prekey_show(void) {
	static fzn_rpc_prekey_show_resp_t v;
	const int rc = fzn_rpc_prekey_show(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("prekey blob:\n");
	print_hex(v.blob, sizeof(v.blob));
	printf("\n");
	return 0;
}

static int do_peer_list(void) {
	static fzn_rpc_peer_list_resp_t v;
	const int rc = peer_list_active(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* THE GRANTS UNREAD ARE SAID, sec 2024: "location:no" for each would be
	 * the read-back of a grant that was never read. */
	const int shares = fzn_rpc_peer_shares(&g_call, &v);
	if (shares != FZN_RPC_OK)
		fprintf(stderr, "whom location is shared with could not be read: %s\n", g_call.error);
	if (v.count == 0) {
		printf("(no peers registered)\n");
	}
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_peer_list_entry_t *e = &v.entries[i];
		printf("%-16s ", e->name);
		/* A node keys a contact by its user's root and names no host
		 * (fuzzypickles sec 284): the root, rather than a key of zeros that names
		 * nobody. */
		static const uint8_t none[32];
		print_hex(memcmp(e->host_pubkey, none, 32) ? e->host_pubkey : e->root_pubkey,
		          sizeof(e->host_pubkey));
		/* Named rather than blank, because the absence of a word is
		 * not a statement: "location: no" says this host answers no
		 * query from that peer, where an empty column says only that
		 * something was not printed. Location is the most sensitive
		 * thing here and it is the read-back for a grant, so it says
		 * which of the two it is every time. */
		/* When sharing, say at what precision, since a coarse or
		 * region grant serves a deliberately degraded track -- the
		 * read-back distinguishes "sharing exactly" from
		 * "sharing coarsened". */
		const char *loc =
		    shares != FZN_RPC_OK ? "unread"
		    : !e->share_location ? "no"
		    : e->share_precision == FZN_RPC_LOCATION_PRECISION_COARSE ? "yes(coarse)"
		    : e->share_precision == FZN_RPC_LOCATION_PRECISION_REGION ? "yes(region)"
		                                                          : "yes";
		cli_safe_t ad;
		printf(" %s location:%s\n", cli_safe(e->address, &ad), loc);
	}
	return 0;
}

static int do_lan_discover(void) {
	static fzn_rpc_lan_discover_resp_t v;
	const int rc = fzn_rpc_lan_discover(&g_call, 1, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (size_t i = 0; i < v.count; i++) {
		printf("found peer=%s at=%llu\n", v.entries[i].address,
		          (unsigned long long)v.entries[i].seen_at);
	}
	if (v.count == 0) printf("(nobody found on this network yet)\n");
	/* Said apart from the list: "could not probe" and "probed and
	 * nobody is there" are different states an empty list conflates. */
	if (v.probed) {
		printf("probe sent -- run this again in a moment\n");
	} else {
		printf("no probe sent: check net.lan_discovery_address and that an identity exists\n");
	}
	return 0;
}

static int do_addr_observe(void) {
	static fzn_rpc_addr_observe_resp_t v;
	const int rc = fzn_rpc_addr_observe(&g_call, 1, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/*
	 * Every answer, named by who gave it, rather than one line reading
	 * "your address is". The peer doing the observing is the only
	 * party that can see the address and so the only one that can lie
	 * about it -- two peers who cannot see each other's replies
	 * agreeing is evidence, and collapsing them would throw away
	 * exactly the disagreement worth noticing.
	 */
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_addr_observed_entry_t *e = &v.entries[i];
		printf("reporter=%s sees=%s at=%llu\n", e->reporter, e->address,
		          (unsigned long long)e->observed_at);
	}
	if (v.count == 0) {
		printf("(no peer has reported an address yet)\n");
	}
	/*
	 * Said separately from the count above, because "asked nobody" and
	 * "asked and nobody has answered yet" are different states and a
	 * single empty list reads as the second when it may be the first.
	 */
	printf("probes sent: %u\n", (unsigned)v.probes_sent);
	if (v.probes_sent > 0) {
		printf("answers arrive over UDP -- run this again in a moment\n");
	}
	return 0;
}

static int do_relay_status(void) {
	static fzn_rpc_relay_status_resp_t v;
	const int rc = fzn_rpc_relay_status(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("relaying: %s\n", v.enabled ? "on" : "off");
	if (v.quota_bytes == 0) {
		/* Spelled out, because a zero that meant "carry nothing" would
		 * be the opposite policy behind the same number. */
		printf("quota: unlimited per peer\n");
	} else {
		printf("quota: %llu bytes per peer per %llu s\n",
		          (unsigned long long)v.quota_bytes, (unsigned long long)v.window_s);
	}
	for (size_t i = 0; i < v.count; i++) {
		printf("peer=%s used=%llu refused=%llu\n", v.entries[i].peer,
		          (unsigned long long)v.entries[i].bytes_used,
		          (unsigned long long)v.entries[i].refused);
	}
	/*
	 * An unlimited quota keeps no rows at all -- fuzzypickles sec 7 is explicit
	 * that it costs no table entry -- so this host does not know what
	 * it has carried. Saying "nothing carried" would be a false
	 * statement rather than an empty one, and it would be made to
	 * exactly the operator running without a ceiling.
	 */
	if (v.quota_bytes == 0) {
		printf("(no per-peer accounting is kept while the quota is unlimited)\n");
	} else if (v.count == 0) {
		printf("(nothing carried for anyone yet)\n");
	}
	return 0;
}

static int do_transfer_list(void) {
	static fzn_rpc_transfer_list_resp_t v;
	const int rc = fzn_rpc_transfer_list(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (v.count == 0 && v.rows_total == 0) {
		printf("nothing moving\n");
		return 0;
	}
	/*
	 * Totals AND rates, because they are different claims: a rate
	 * alone reports a finished transfer as nothing, and a total alone
	 * cannot tell a stall from a completion. Raw bytes rather than a
	 * rounded size -- this is what a script compares, and rounding
	 * would make two hosts disagree about the same traffic.
	 */
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_transfer_entry_t *e = &v.entries[i];
		if (e->family[0])
			printf("family=%s peer=%s key=", e->family, e->peer_address);
		else
			printf("cmd=0x%02x peer=%s key=", e->subsystem, e->peer_address);
		if (e->key_len == 0) {
			printf("-");
		} else if (e->key_kind == FZN_RPC_METER_KEY_BLOB) {
			print_hex(e->key, e->key_len);
		} else {
			printf("%.*s", (int)e->key_len, (const char *)e->key);
		}
		printf(" down=%llu up=%llu rate_down=%llu rate_up=%llu since=%llu last=%llu\n",
		          (unsigned long long)e->bytes_down, (unsigned long long)e->bytes_up,
		          (unsigned long long)e->rate_down, (unsigned long long)e->rate_up,
		          (unsigned long long)e->first_seen, (unsigned long long)e->last_seen);
	}
	/*
	 * What is NOT on the list, said out loud. A bounded answer that does
	 * not admit its bound reads as a complete one, and the two are
	 * indistinguishable to anything parsing this.
	 */
	if (v.rows_total > v.count) {
		printf("showing %u of %u rows (all a reply holds)\n", (unsigned)v.count,
		          (unsigned)v.rows_total);
	}
	/*
	 * The node's own sums, not this program's. Adding the rows
	 * above would understate by whatever the reply could not carry,
	 * and would do it silently -- a row that did not arrive looks
	 * exactly like a row that does not exist.
	 */
	for (size_t i = 0; i < v.subsystem_count; i++) {
		const fzn_rpc_transfer_subsystem_t *t = &v.subsystems[i];
		if (t->family[0])
			printf("subsystem family=%s", t->family);
		else
			printf("subsystem cmd=0x%02x", t->subsystem);
		printf(" rows=%u down=%llu up=%llu rate_down=%llu rate_up=%llu\n", (unsigned)t->rows,
		          (unsigned long long)t->bytes_down, (unsigned long long)t->bytes_up,
		          (unsigned long long)t->rate_down, (unsigned long long)t->rate_up);
		if (t->evicted_down == 0 && t->evicted_up == 0) continue;
		printf("cmd=0x%02x evicted down=%llu up=%llu (counted, peer no longer tracked)\n",
		          t->subsystem, (unsigned long long)t->evicted_down,
		          (unsigned long long)t->evicted_up);
	}
	for (size_t i = 0; i < v.host_count; i++) {
		const fzn_rpc_transfer_host_t *h = &v.hosts[i];
		printf("host peer=%s rows=%u down=%llu up=%llu "
		          "rate_down=%llu rate_up=%llu\n",
		          h->peer_address, (unsigned)h->rows,
		          (unsigned long long)h->bytes_down, (unsigned long long)h->bytes_up,
		          (unsigned long long)h->rate_down, (unsigned long long)h->rate_up);
	}
	/* Same admission as the rows, for the same reason: a breakdown
	 * that does not say it is partial reads as a complete one. */
	if (v.hosts_total > v.host_count) {
		printf("showing %u of %u hosts (all a reply holds)\n", (unsigned)v.host_count,
		          (unsigned)v.hosts_total);
	}
	return 0;
}

static int do_link_status(void) {
	static fzn_rpc_leg_list_resp_t v;
	const int rc = fzn_rpc_leg_list(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (v.count == 0) {
		/*
		 * A link is registered on first use, so an empty table means
		 * nothing has been sent anywhere yet -- which is a different
		 * thing from every link being down, and worth saying rather
		 * than printing an empty list somebody reads as failure.
		 */
		printf("no links registered -- nothing has been sent to a peer yet\n");
		return 0;
	}
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_leg_entry_t *e = &v.entries[i];
		char transport[24];
		printf("link %s %s metric=%u cost=%u", e->address,
		          fzn_rpc_transport_name(e->transport, transport, sizeof(transport)),
		          (unsigned)e->metric, (unsigned)e->cost);
		/*
		 * The PREDICATE, not the value. A link measured at 0 ms is a
		 * fast one -- loopback, a peer on the same machine -- and
		 * printing "rtt=0" for both that and an unmeasured link is
		 * the conflation the table itself had to stop making.
		 */
		if (e->replied > 0) {
			printf(" rtt=%ums", (unsigned)e->rtt_ms);
		} else {
			printf(" rtt=unmeasured");
		}
		printf(" %u/%u answered", (unsigned)e->replied, (unsigned)e->sent);
		if (e->consecutive_failures > 0) {
			printf(" failures=%u", (unsigned)e->consecutive_failures);
		}
		if (e->outstanding) printf(" outstanding");
		if (!e->in_use) printf(" unused");
		printf("\n");
		/* Ages, because the table's clock is monotonic and a stamp
		 * off it means nothing on this side of the socket. */
		if (e->sent > 0) {
			printf("  last attempt %llums ago", (unsigned long long)e->since_attempt_ms);
			if (e->replied > 0) {
				printf(", last reply %llums ago",
				          (unsigned long long)e->since_success_ms);
			} else {
				printf(", never answered");
			}
			printf("\n");
		}
		/* Unlimited is the default and every link's state until
		 * something configures otherwise, so it says so rather than
		 * rendering as a budget of nothing fully spent. */
		if (e->budget_limit == 0) {
			printf("  budget unlimited\n");
		} else {
			printf("  budget %llu/%llu bytes per %llums\n",
			          (unsigned long long)e->budget_spent,
			          (unsigned long long)e->budget_limit,
			          (unsigned long long)e->budget_window_ms);
		}
	}
	return 0;
}

/*
 * ONE FILE, AND WHO CLAIMS IT. library-list gives a count, and a count is the
 * part that cannot be acted on: which host to wake, which to ask. Holders are
 * printed as full keys, one per line so they can be piped.
 */
static int do_library_show(const cli_opts_t *o) {
	uint8_t root[32];
	if (!o->root || hex_decode(o->root, root, sizeof(root)) != 0) {
		say("library-show requires --root HEX (64 hex chars)\n");
		return 2;
	}
	static fzn_rpc_library_show_resp_t v;
	const int rc = fzn_rpc_library_show(&g_call, root, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (v.unreadable) {
		printf("name: (a newer host wrote this -- its record cannot be read here)\n");
	} else {
		char safe[2 * 256 + 1];
		printf("name: %s\n",
		       v.name_len ? fzn_rpc_tty_escape(v.name, v.name_len, safe, sizeof safe)
		                  : "(unnamed)");
		if (v.kind_len) printf("kind: %s\n", fzn_rpc_tty_escape(v.kind, v.kind_len, safe,
		                                                     sizeof safe));
		if (v.size) printf("size: %llu bytes\n", (unsigned long long)v.size);
		if (v.duration_ms)
			printf("duration: %llu ms\n", (unsigned long long)v.duration_ms);
	}
	printf("held here: %s\n", v.held_here ? "yes" : "no");
	printf("holders: %u\n", (unsigned)v.holders);
	for (size_t i = 0; i < v.holder_count; i++) {
		printf("  ");
		print_hex(v.holder_keys[i], 32);
		printf("\n");
	}
	/* Said, not implied: the count is of claims, and more can
	 * claim it than one response carries. */
	if (v.holders > v.holder_count)
		printf("  (%u more than this response carries)\n",
		       (unsigned)(v.holders - v.holder_count));
	return 0;
}

static int do_library_add(const cli_opts_t *o) {
	static fzn_rpc_library_add_req_t lreq;
	memset(&lreq, 0, sizeof lreq);
	if (!o->root || hex_decode(o->root, lreq.root, sizeof lreq.root) != 0) {
		say("library-add requires --root HEX (64 hex characters)\n");
		return 2;
	}
	if (!o->key || hex_decode(o->key, lreq.content_key, sizeof lreq.content_key) != 0) {
		say("library-add requires --key HEX (64 hex characters)\n");
		return 2;
	}
	if (o->name) {
		lreq.name_len = strlen(o->name);
		if (lreq.name_len > 255) {
			say("--name is too long\n");
			return 2;
		}
		memcpy(lreq.name, o->name, lreq.name_len);
	}
	if (o->kind) {
		lreq.kind_len = strlen(o->kind);
		if (lreq.kind_len > 64) {
			say("--kind is too long\n");
			return 2;
		}
		memcpy(lreq.kind, o->kind, lreq.kind_len);
	}
	unsigned long long n = 0;
	if (o->size) {
		if (parse_count(o->size, ULLONG_MAX, &n) != 0) {
			say("--size must be a number of bytes\n");
			return 2;
		}
		lreq.size = n;
	}
	if (o->duration) {
		if (parse_count(o->duration, ULLONG_MAX, &n) != 0) {
			say("--duration must be a number of milliseconds\n");
			return 2;
		}
		lreq.duration_ms = n;
	}
	const int rc = fzn_rpc_library_add(&g_call, &lreq);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("catalogued\n");
	return 0;
}

static int do_library_play(const cli_opts_t *o) {
	uint8_t root[32];
	if (!o->root || hex_decode(o->root, root, sizeof(root)) != 0) {
		say("library-play requires --root HEX (64 hex chars)\n");
		return 2;
	}
	/*
	 * THE LOOP LIVES HERE, exactly as blob-scrub's does and for the same
	 * reason: each request is bounded so the node stays responsive to
	 * everybody else, and a long read becomes many short ones. It is also
	 * what makes this a stream -- each slice is written out as it arrives
	 * rather than accumulated and handed over at the end.
	 *
	 * IT STOPS AT AN UNDERRUN RATHER THAN WAITING. A CLI that blocked
	 * would have to decide how long to wait for bytes that may never
	 * come, and the honest answer belongs to whoever is driving the
	 * fetch: this reports where it got to and exits 2, so a script can
	 * tell "the file ended" from "the file has not arrived yet".
	 */
	/*
	 * WHERE TO START. The node holds no cursor -- every request carries its
	 * own offset -- so seeking from a script is just naming one.
	 *
	 * NOT BOUNDED BY THE PLAYABLE PREFIX: an offset into a hole is a
	 * legitimate thing to ask for and the honest answer is the underrun
	 * below, not a refusal. Bounding it here would make the same command
	 * succeed or fail depending on how far a fetch had got.
	 */
	uint64_t at = 0;
	if (o->offset) {
		unsigned long long n = 0;
		if (parse_count(o->offset, ULLONG_MAX, &n) != 0) {
			say("--offset must be a number of bytes\n");
			return 2;
		}
		at = (uint64_t)n;
	}
	/* OPENED ONLY ONCE THE ARGUMENTS ARE READ: a refused offset left an
	 * empty file behind, and its handle open. */
	FILE *out = NULL;
	if (o->out) {
		out = fopen(o->out, "wb");
		if (!out) {
			say("cannot write %s\n", o->out);
			return 1;
		}
	}
	/* Separate from `at`, which is a POSITION once an offset is allowed.
	 * Reporting the position as the amount written would overstate every
	 * seeked read by exactly the offset. */
	uint64_t wrote = 0;
	uint64_t size = 0, playable = 0;
	int complete = 0, stalled = 0;
	for (;;) {
		static fzn_rpc_library_play_resp_t v;
		const int rc = fzn_rpc_library_play(&g_call, root, at, (uint16_t)FZN_RPC_LIBRARY_PLAY_MAX_SLICE, &v);
		if (rc != FZN_RPC_OK) {
			if (out) fclose(out);
			return call_failed(rc);
		}
		size = v.size;
		playable = v.playable;
		complete = v.complete;
		if (v.underrun) {
			stalled = 1;
			break;
		}
		if (v.data_len == 0) break; /* end of file */
		if (out && fwrite(v.data, 1, v.data_len, out) != v.data_len) {
			say("cannot write %s\n", o->out);
			fclose(out);
			return 1;
		}
		at += v.data_len;
		wrote += v.data_len;
		if (!out) break; /* reporting only: one round trip is enough */
	}
	if (out) {
		/* Both, whatever the first says: a failed flush still closes. */
		const int flushed = fflush(out) == 0;
		if (fclose(out) != 0 || !flushed) {
			say("cannot write %s\n", o->out);
			return 1;
		}
	}
	printf("%llu of %llu bytes playable%s\n", (unsigned long long)playable,
	       (unsigned long long)size, complete ? " (all of it is here)" : "");
	if (out) printf("wrote %llu bytes to %s\n", (unsigned long long)wrote, o->out);
	if (stalled) {
		printf("stopped at %llu: the rest has not arrived yet\n", (unsigned long long)at);
		/* A SEEK INTO WHAT HAS NOT ARRIVED moves the fetch there (fuzznet
		 * fuzzypickles sec 998), so the next run finds these bytes first rather than
		 * after everything before them. Only when an offset was asked for:
		 * a read from the start is already where a fetch begins. */
		if (o->offset) {
			if (fzn_rpc_blob_fetch_at(&g_call, root, at) == FZN_RPC_OK)
				printf("asked the fetch to bring it from %llu next\n", (unsigned long long)at);
			else
				printf("could not move the fetch there: %s\n", g_call.error);
		}
		return 2;
	}
	return 0;
}

static int do_notes_add(const cli_opts_t *o) {
	uint8_t parent[32];
	memset(parent, 0, sizeof(parent));
	/* No --parent is the top level, which is the all-zero root: not a
	 * node, has no record, and cannot be moved. */
	if (o->parent && hex_decode(o->parent, parent, sizeof(parent)) != 0) {
		say("--parent takes 64 hex characters\n");
		return 2;
	}
	if (!o->title || !*o->title) {
		say("notes-add requires --title\n");
		return 2;
	}
	/*
	 * NAMES RATHER THAN NUMBERS, and only what this build can write: a
	 * numeric option would let a user invent a type no reader knows. See
	 * control.h on why an unknown type is preserved on read and refused
	 * on write, and fzn_note_type_writable on why `attachment` is absent.
	 */
	uint16_t note_type = FZN_NOTE_TYPE_NOTE;
	if (o->type) {
		if (strcmp(o->type, "note") == 0) {
			note_type = FZN_NOTE_TYPE_NOTE;
		} else if (strcmp(o->type, "list") == 0) {
			note_type = FZN_NOTE_TYPE_LIST;
		} else if (strcmp(o->type, "folder") == 0) {
			note_type = FZN_NOTE_TYPE_FOLDER;
		} else {
			say("--type must be note, list or folder\n");
			return 2;
		}
	}
	if (o->items_len && o->text) {
		say("give --item or --text, not both: a checklist spends the same "
		                "bytes prose would\n");
		return 2;
	}
	if (o->items_len) note_type = FZN_NOTE_TYPE_LIST;
	const char *text = o->items_len ? (const char *)o->items : (o->text ? o->text : "");
	const size_t text_len = o->items_len ? o->items_len : strlen(text);
	if (strlen(o->title) > FZN_RPC_NOTES_TITLE_MAX || text_len > FZN_RPC_NOTES_TEXT_MAX) {
		say("failed to build request (is the note too long?)\n");
		return 1;
	}
	/* A person typing a note: created NOW, and never skipped -- two notes
	 * may legitimately share a title, and refusing the second would be a
	 * client deciding the user did not mean it. */
	static fzn_rpc_notes_add_resp_t v;
	const int rc = fzn_rpc_notes_add(&g_call, parent, o->title, strlen(o->title), text, text_len, 0, 0,
	                                  note_type, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("id: ");
	print_hex(v.id, sizeof(v.id));
	printf("\n");
	return 0;
}

static int do_notes_edit(const cli_opts_t *o) {
	uint8_t id[32];
	uint8_t fields = 0;
	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0) {
		say("notes-edit requires --id HEX (64 hex characters)\n");
		return 2;
	}
	/*
	 * ABSENT IS NOT EMPTY. Only the fields actually given are sent, and
	 * the node keeps the rest -- so `notes-edit --id X --title "New"`
	 * changes the title and leaves the body alone. Clearing a field is
	 * still possible and has to be said: --text "" is an empty text.
	 */
	if (o->title) fields |= FZN_RPC_NOTES_EDIT_TITLE;
	if (o->text) fields |= FZN_RPC_NOTES_EDIT_TEXT;
	if (o->trash) fields |= FZN_RPC_NOTES_EDIT_TRASH;
	if (o->untrash) fields |= FZN_RPC_NOTES_EDIT_UNTRASH;
	if (o->trash && o->untrash) {
		say("--trash and --untrash ask for opposite things\n");
		return 2;
	}
	if (fields == 0) {
		say("notes-edit needs --title, --text, --trash or --untrash; with "
		                "none of them there is nothing to change\n");
		return 2;
	}
	const char *title = o->title ? o->title : "", *text = o->text ? o->text : "";
	if (strlen(title) > FZN_RPC_NOTES_TITLE_MAX || strlen(text) > FZN_RPC_NOTES_TEXT_MAX) {
		say("failed to build request (is the note too long?)\n");
		return 1;
	}
	int row = -1;
	if (parse_row(o, &row) != 0) return 2;
	if (row >= 0) {
		/* ONE VERSION OF SEVERAL, sec 2023: each field said of it, in turn,
		 * as the node's writes take a row. */
		const fzn_rpc_note_at_t at = { row, NULL };
		int rc = FZN_RPC_OK;
		if (o->title)
			rc = fzn_rpc_note_set_at(&g_call, id, &at, FZN_RPC_NOTE_SET_TITLE, (const uint8_t *)title,
			                         strlen(title));
		if (rc == FZN_RPC_OK && o->text) rc = fzn_rpc_note_set_text_at(&g_call, id, &at, text, strlen(text));
		if (rc == FZN_RPC_OK && (o->trash || o->untrash))
			rc = fzn_rpc_note_set_at(&g_call, id, &at, o->trash ? FZN_RPC_NOTE_SET_TRASH : FZN_RPC_NOTE_SET_UNTRASH,
			                         NULL, 0);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("id: ");
		print_hex(id, sizeof(id));
		printf("\n");
		return 0;
	}
	const int rc = fzn_rpc_notes_edit(&g_call, id, fields, title, strlen(title), text, strlen(text));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("id: ");
	print_hex(id, sizeof(id));
	printf("\n");
	return 0;
}

/* notes-share and notes-unshare, told apart by `cmd`. */
static int do_notes_share(const cli_opts_t *o, const char *cmd) {
	const int sharing = strcmp(cmd, "notes-share") == 0;
	uint8_t subtree[32];
	if (!o->id || hex_decode(o->id, subtree, sizeof(subtree)) != 0) {
		say("%s requires --id HEX (the note to publish)\n", cmd);
		return 2;
	}
	if (o->to && o->to_group) {
		say("%s takes --to OR --to-group, not both\n", cmd);
		return 2;
	}
	if (!o->to && !o->to_group) {
		say("%s requires --to NAME (a contact) or --to-group NAME\n", cmd);
		return 2;
	}
	const char *whom = o->to ? o->to : o->to_group;
	if (!*whom) {
		say("%s was given an empty name\n", cmd);
		return 1;
	}
	if (o->backfill && !o->to_group) {
		say("--backfill applies to --to-group: a contact has no "
		                "roster to grow\n");
		return 2;
	}
	if (strlen(whom) > CLI_WHO_MAX) {
		say("failed to build request\n");
		return 1;
	}
	/*
	 * SAY WHAT UN-SHARING ACTUALLY DID. fuzzypickles sec 22 settled that it stops future
	 * sends and cannot recall what a contact already holds, and a user who
	 * is not told that will believe they have withdrawn something.
	 */
	if (!sharing) {
		const int rc = fzn_rpc_notes_unshare(&g_call, subtree, whom, strlen(whom), o->to_group != NULL);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("no longer sharing: %s will get no further updates.\n", whom);
		printf("what they already have stays on their device -- this cannot "
		       "recall it.\n");
		return 0;
	}
	static fzn_rpc_notes_share_resp_t sv;
	const int rc = fzn_rpc_notes_share(&g_call, subtree, whom, strlen(whom), o->to_group != NULL,
	                                    o->backfill, &sv);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("shared\n");
	/*
	 * SAY WHEN A PUBLISH IS PARTIAL. The push sends only the claims this
	 * host issued, so notes the user wrote on another of their own devices
	 * stay behind -- fuzzypickles sec 22. On stderr and named: the success
	 * line stays parseable and the shortfall is still impossible to miss.
	 */
	if (sv.withheld > 0) {
		/* Spelled for one as well as for many: one is the commonest answer
		 * a person will see, and "1 note(s)" reads as a machine talking. */
		say(
		        "note: %zu note%s under this one %s written on another of "
		        "your devices and %s NOT being published -- a share carries only "
		        "what this host wrote. Share from that device as well, or run "
		        "notes-shares to see the count change.\n",
		        sv.withheld, sv.withheld == 1 ? "" : "s",
		        sv.withheld == 1 ? "was" : "were",
		        sv.withheld == 1 ? "is" : "are");
	}
	return 0;
}

static int do_notes_shares(void) {
	static fzn_rpc_notes_shares_resp_t v;
	const int rc = fzn_rpc_notes_shares(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	size_t out_n = 0, in_n = 0;
	for (size_t i = 0; i < v.count; i++) {
		if (v.entries[i].incoming) { in_n++; } else { out_n++; }
	}
	if (out_n == 0 && in_n == 0) {
		printf("nothing is shared, in either direction\n");
		return 0;
	}
	if (out_n) printf("you publish:\n");
	for (size_t i = 0; i < v.count; i++) {
		if (v.entries[i].incoming) continue;
		printf("  to %-20s ", v.entries[i].peer);
		print_hex(v.entries[i].subtree, 32);
		/* Whether a member who joins later is caught up (fuzzypickles sec 22),
		 * said on every group row because it cannot be undone. */
		if (v.entries[i].to_group)
			printf(v.entries[i].backfill ? "  (group; catches up new members)"
			                             : "  (group; new members get what follows)");
		printf("\n");
		/*
		 * Repeated here and not only at share time because a share
		 * is LIVE: a folder that was whole when published becomes
		 * partial as soon as the user writes into it from their
		 * other device, and nothing would announce that.
		 */
		if (v.entries[i].withheld)
			printf("      %zu note%s here %s written on another of your devices and "
			       "%s NOT published\n",
			       v.entries[i].withheld, v.entries[i].withheld == 1 ? "" : "s",
			       v.entries[i].withheld == 1 ? "was" : "were",
			       v.entries[i].withheld == 1 ? "is" : "are");
	}
	if (in_n) printf("published to you:\n");
	for (size_t i = 0; i < v.count; i++) {
		if (!v.entries[i].incoming) continue;
		/*
		 * THE KEY IS PRINTED WHETHER OR NOT A NAME WAS FOUND, and
		 * on its own line labelled with the flag that takes it,
		 * because this is where a recipient gets it from: every
		 * read of a shared note is `--from KEY` and there is no
		 * other listing. A row that showed only a nickname would
		 * be a share the user can see and cannot open.
		 */
		printf("  note ");
		print_hex(v.entries[i].subtree, 32);
		printf("\n    from %s\n      --from ",
		       v.entries[i].peer_len ? v.entries[i].peer : "(not a contact of yours)");
		print_hex(v.entries[i].issuer, 32);
		printf("\n");
	}
	if (v.truncated) printf("(more than %u rows; the rest are not shown)\n",
	                        FZN_RPC_NOTES_SHARES_LIST_MAX);
	return 0;
}

/* The tree --from or --from-group names, into `from`; 0, or -1 said. */
static int parse_from(const cli_opts_t *o, uint8_t from[32]) {
	memset(from, 0, 32);
	if (o->from && o->from_group) {
		say("--from and --from-group name different trees; give one\n");
		return -1;
	}
	if (o->from_group && hex_decode(o->from_group, from, 32) != 0) {
		say("--from-group takes 64 hex characters (a group's chat_id, as "
		                "group-list prints it)\n");
		return -1;
	}
	/* A SHARER BY THE NAME notes-shares and peer-list print, sec 1983, or
	 * its key; a name two contacts share refused, as everywhere (sec 893). */
	if (o->from && !(strlen(o->from) == 64 && hex_decode(o->from, from, 32) == 0)) {
		static fzn_rpc_peer_list_resp_t peers;
		cli_safe_t n;
		size_t found = 0;
		const int rc = peer_list_active(&g_call, &peers);
		if (rc != FZN_RPC_OK) {
			(void)call_failed(rc);
			return -1;
		}
		for (size_t i = 0; i < peers.count; i++)
			if (peers.entries[i].name_len == strlen(o->from) &&
			    memcmp(peers.entries[i].name, o->from, peers.entries[i].name_len) == 0 && !found++)
				memcpy(from, peers.entries[i].root_pubkey, 32);
		if (found != 1) {
			if (found)
				say("%zu contacts are named %s: give the sharer's key, as notes-shares prints it\n", found,
				    cli_safe(o->from, &n));
			else
				say("no contact is named %s: --from takes a sharer's name or key, as notes-shares "
				    "prints it\n", cli_safe(o->from, &n));
			return -1;
		}
	}
	return 0;
}

/*
 * A FILE INTO A FOLDER (sec 1000): put privately, then attached by
 * its reference. Private, because the key travels in the note anyway and a
 * public tier would let anybody holding the same bytes find it.
 */
static int do_notes_attach(const cli_opts_t *o) {
	uint8_t parent[32] = {0};
	if (!o->file) {
		say("notes-attach requires --file PATH\n");
		return 2;
	}
	if (o->parent && hex_decode(o->parent, parent, sizeof parent) != 0) {
		say("--parent takes 64 hex characters (a folder's id)\n");
		return 2;
	}
	const char *title = o->title;
	if (!title) {
		title = strrchr(o->file, '/');
		title = title ? title + 1 : o->file;
	}
	static fzn_rpc_blob_add_resp_t put;
	int rc = blob_add_stepped(o->file, FZN_RPC_BLOB_TIER_PRIVATE, &put);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	uint8_t id[32];
	rc = fzn_rpc_notes_attach(&g_call, parent, put.root, put.key, put.byte_len, title,
	                           strlen(title), id);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	char hex[65];
	fzn_hex_encode(id, 32, hex);
	printf("id: %s\n", hex);
	printf("bytes: %llu\n", (unsigned long long)put.byte_len);
	return 0;
}

/* An attachment's file: where it stands, and on asking, fetched or written
 * out. From a sharer's tree it is fetched from the sharer, whose share is
 * what lets this user have it (sec 1000). */
static int do_notes_file(const cli_opts_t *o) {
	uint8_t id[32], from[32], root[32], key[32];
	uint64_t length = 0;
	if (parse_from(o, from) != 0) return 1;
	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0) {
		say("notes-file requires --id HEX (64 hex characters)\n");
		return 2;
	}
	const int shared = o->from || o->from_group;
	int rc = fzn_rpc_note_ref(&g_call, id, shared ? from : NULL, o->from_group != NULL, root, key,
	                           &length);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	char hex[65];
	fzn_hex_encode(root, 32, hex);
	printf("root: %s\n", hex);
	printf("bytes: %llu\n", (unsigned long long)length);
	if (o->fetch) {
		static fzn_rpc_blob_fetch_resp_t got;
		rc = fzn_rpc_blob_fetch_ref(&g_call, root, key, length, &got);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("fetching -- run notes-file again to see how much is here\n");
	}
	static fzn_rpc_blob_status_resp_t st;
	rc = fzn_rpc_blob_status(&g_call, root, &st);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!st.known)
		printf("here: none of it\n");
	else if (st.complete)
		printf("here: all of it\n");
	else
		printf("here: %llu of %llu parts\n", (unsigned long long)st.leaves_held,
		       (unsigned long long)st.leaf_count);
	if (o->out) {
		if (!st.known || !st.complete) {
			say("not all of it is here yet; --fetch it first\n");
			return 1;
		}
		static fzn_rpc_blob_export_resp_t ex;
		rc = fzn_rpc_blob_export(&g_call, root, key, o->out, strlen(o->out), &ex);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("wrote %s\n", o->out);
	}
	return 0;
}

static void print_mail_parts(const uint8_t id[32]);

static int do_notes_show(const cli_opts_t *o) {
	uint8_t id[32];
	uint8_t from[32];
	/*
	 * --from names a SHARER BY KEY, because that is what an incoming
	 * share row carries: a record arrives with an issuer, not a nickname,
	 * and resolving one to the other is a thing only a client with a
	 * contact list can do. `notes-shares` prints the keys.
	 */
	if (parse_from(o, from) != 0) return 1;
	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0) {
		say("notes-show requires --id HEX (64 hex characters)\n");
		return 2;
	}
	int row = -1;
	if (parse_row(o, &row) != 0) return 2;
	static fzn_rpc_notes_show_resp_t v;
	const int rc = fzn_rpc_notes_show_at(&g_call, id, from, o->from_group != NULL, row, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	char tsafe[2 * FZN_RPC_PEER_TEXT_MAX + 1];
	printf("%s\n",
	       v.title_len ? fzn_rpc_tty_escape(v.title, v.title_len, tsafe, sizeof tsafe)
	                   : "(untitled)");
	/*
	 * WHAT `text` MEANS DEPENDS ON THE TYPE, so printing it as a
	 * string is only right for one of them. A LIST spends those
	 * bytes on a length-prefixed item sequence; printing that raw
	 * puts the length bytes on a terminal as control characters.
	 */
	if (v.content_type == FZN_NOTE_TYPE_LIST) {
		fzn_note_t note;
		fzn_note_item_t item;
		size_t cursor = 0;
		fzn_note_err_t e;
		memset(&note, 0, sizeof note);
		note.flags = v.flags;
		note.text = (const uint8_t *)v.text;
		note.text_len = v.text_len;
		printf("\n");
		while ((e = fzn_note_item_next(&note, &cursor, &item)) == FZN_NOTE_OK) {
			char safe[2 * FZN_RPC_PEER_TEXT_MAX + 1];
			printf("  [%c] %s\n",
			       (item.flags & FZN_NOTE_ITEM_FLAG_CHECKED) ? 'x' : ' ',
			       fzn_rpc_tty_escape((const char *)item.text, item.text_len, safe,
			                      sizeof safe));
		}
		/* A clean end is FZN_NOTE_ERR_SHORT. Anything else means
		 * the sequence was truncated, and saying so beats
		 * printing the items that did parse and stopping. */
		if (e != FZN_NOTE_ERR_SHORT)
			printf("  [the rest of this list is unreadable: %s]\n",
			       fzn_note_err_str(e));
	} else if (v.content_type == FZN_NOTE_TYPE_PERSON || v.content_type == FZN_NOTE_TYPE_EVENT
	           || v.content_type == FZN_NOTE_TYPE_TASK) {
		/* AN ITEM's FIELDS, secs 1621 and 1626, one a line as the notebook
		 * shows them (`pim/item_lines.h`): its text is a layout, and
		 * printed raw it would be bytes. */
		static char lines[4 * 256 * 1024], safe[2 * sizeof lines + 1];
		size_t len = 0;
		const int person = v.content_type == FZN_NOTE_TYPE_PERSON, task = v.content_type == FZN_NOTE_TYPE_TASK;

		if (fzn_item_lines_write((const uint8_t *)v.text, v.text_len,
		                         person ? fzn_person_kind_names : task ? fzn_task_kind_names : fzn_event_kind_names,
		                         person ? FZN_PERSON_KIND_NAMES : task ? FZN_TASK_KIND_NAMES : FZN_EVENT_KIND_NAMES,
		                         lines, sizeof lines, &len))
			printf("\n%s\n", fzn_rpc_tty_escape(lines, len, safe, sizeof safe));
		else if (v.text_len)
			printf("\n  [the fields do not read]\n");
	} else if (v.content_type == FZN_NOTE_TYPE_MAIL) {
		/* A MAIL, sec 1636: who, to whom and when, then its text -- the
		 * raw message is MIME, base64 as often as not. */
		static const char *const shown[] = { "From", "To", "Cc", "Date" };
		static char raw[4096], words[4096], text[256 * 1024], safe[2 * sizeof text + 1];
		const size_t head = fzn_mail_body_at((const uint8_t *)v.text, v.text_len);
		size_t raw_n = 0, n = 0;

		printf("\n");
		for (size_t h = 0; h < sizeof shown / sizeof shown[0]; h++)
			if (fzn_mail_header((const uint8_t *)v.text, head, shown[h], 0, raw, sizeof raw, &raw_n)
			    && fzn_mail_words(raw, raw_n, words, sizeof words, &n))
				printf("%s: %s\n", shown[h], fzn_rpc_tty_escape(words, n, safe, sizeof safe));
		if (fzn_mail_text((const uint8_t *)v.text, v.text_len, text, sizeof text, &n))
			printf("\n%s\n", fzn_rpc_tty_escape(text, n, safe, sizeof safe));
		else
			printf("\n  [no plain text in this message]\n");
		/* ITS ATTACHMENTS, sec 1643 -- this user's own mail only: the
		 * host measures a part set aside from its file. */
		if (!o->from && !o->from_group) print_mail_parts(id);
	} else if (v.content_type == FZN_NOTE_TYPE_FOLDER) {
		printf("\n[a folder: its children are the point -- notes-list --parent it]\n");
	} else if (!fzn_note_type_known(v.content_type)) {
		/*
		 * SHOWN, NEVER DROPPED. Another of your hosts is newer
		 * than this one and wrote something this build cannot
		 * render. Its place in the tree is still known, so say
		 * what it is and leave it alone.
		 */
		printf("\n[a note of type 0x%04x, which this host is too old to read.\n"
		       " It is kept and re-published unchanged.]\n",
		       (unsigned)v.content_type);
		/* The text on its own lines, so a note can be piped somewhere
		 * without the header having to be stripped off it. */
	} else if (v.text_len) {
		static char safe[2 * FZN_RPC_NOTES_TEXT_MAX + 1];
		printf("\n%s\n", fzn_rpc_tty_escape(v.text, v.text_len, safe, sizeof safe));
	}
	printf("\nid: ");
	print_hex(v.id, sizeof(v.id));
	printf("\n");
	{
		int at_top = 1;
		for (size_t k = 0; k < sizeof(v.parent); k++)
			if (v.parent[k]) at_top = 0;
		if (!at_top) {
			printf("parent: ");
			print_hex(v.parent, sizeof(v.parent));
			printf("\n");
		}
	}
	if (!v.reachable) printf("[elsewhere: the root cannot reach this note]\n");
	/* ITS VERSIONS SAID, sec 2023: one from each device that changed it
	 * apart, each shown and kept by its row. A node that names none says
	 * only that there are more than one. */
	if (v.versions > 1) {
		char hex[65];
		for (size_t k = 0; k < sizeof(v.id); k++) snprintf(hex + 2 * k, 3, "%02x", v.id[k]);
		printf("[--row %d of %d versions: your devices changed this note apart.\n"
		       " notes-show --id %s --row N shows another, from 0;\n"
		       " notes-keep --id %s --row %d keeps this one, the others going to its history]\n",
		       v.row, v.versions, hex, hex, v.row);
	} else if (v.contested) {
		printf("[more than one version: your devices changed this note apart, and this node\n"
		       " names no versions to choose from]\n");
	}
	return 0;
}

/* notes-keep, sec 2023: one version of a note made the note on every
 * device, the others going to its history, as the notebook's Keep this
 * version does. */
static int do_notes_keep(const cli_opts_t *o) {
	uint8_t id[32];
	int row = -1;
	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0 || !o->row) {
		say("notes-keep requires --id HEX (64 hex characters) and --row N, the version kept, as "
		    "notes-show and notes-list number them\n");
		return 2;
	}
	if (parse_row(o, &row) != 0) return 2;
	const fzn_rpc_note_at_t at = { row, NULL };
	const int rc = fzn_rpc_note_set_at(&g_call, id, &at, FZN_RPC_NOTE_SET_KEEP, NULL, 0);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("kept version %d; the others are in the note's history (notes-history --id %s)\n", row, o->id);
	return 0;
}

static int do_notes_list(const cli_opts_t *o) {
	uint8_t parent[32];
	uint8_t from[32];
	memset(parent, 0, sizeof(parent));
	if (parse_from(o, from) != 0) return 1;
	if (o->parent && hex_decode(o->parent, parent, sizeof(parent)) != 0) {
		say("--parent takes 64 hex characters\n");
		return 2;
	}
	static fzn_rpc_notes_list_resp_t v;
	const int rc = fzn_rpc_notes_list(&g_call, parent, from, o->from_group != NULL, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (v.count == 0) {
		/* Said positively: no notes is the ordinary starting
		 * state rather than a command that did not work. */
		printf("you have no notes here yet\n");
		return 0;
	}
	for (size_t i = 0; i < v.count; i++) {
		char tsafe[2 * FZN_RPC_PEER_TEXT_MAX + 1];
		printf("%-40s ",
		       v.entries[i].title_len
		           ? fzn_rpc_tty_escape(v.entries[i].title, v.entries[i].title_len, tsafe,
		                            sizeof tsafe)
		           : "(untitled)");
		print_hex(v.entries[i].id, sizeof(v.entries[i].id));
		/*
		 * Both marks are printed because both change what the
		 * user is looking at. "elsewhere" is a note the top
		 * level cannot reach -- in a loop, or waiting for a
		 * parent that has not arrived -- shown here rather than
		 * lost. "contested" is one two of your hosts disagree
		 * about, which is why it appears twice; unmarked, that
		 * reads as a bug in the software.
		 */
		if (!v.entries[i].reachable) printf("  [elsewhere]");
		/* WHICH VERSION THIS ROW IS, sec 2023, as notes-show --row names it. */
		if (v.entries[i].versions > 1)
			printf("  [--row %d of %d versions]", v.entries[i].version, v.entries[i].versions);
		else if (v.entries[i].contested)
			printf("  [contested]");
		/* A file is read with notes-file, not notes-show (sec 1000). */
		if (v.entries[i].content_type == FZN_NOTE_TYPE_ATTACHMENT) printf("  [file]");
		printf("\n");
	}
	if (v.truncated) {
		/* Not "more than 256": with long titles a listing stops well
		 * short of that (fuzzypickles sec 170). */
		printf("(more notes than one listing carries; the rest are not shown)\n");
	}
	return 0;
}

/* A FOLDER's ADDRESS-BOOK ENTRIES AS vCard, sec 1623: each entry opened
 * whole and written here, so a node that does not write vCard still has
 * its entries exported. An entry whose text is not here yet is named on
 * stderr and left out, never written half. */
/* THE AGENDA AND THE TASKS, secs 1637 and 1642: read through the client's
 * calls, each row a line, times in the local zone. */
static fzn_rpc_agenda_row_t g_rows[4096];

static int do_notes_agenda(const cli_opts_t *o) {
	char *end = NULL;
	const long days = o->duration ? strtol(o->duration, &end, 10) : 7;
	size_t count = 0, total = 0;
	time_t now = time(NULL);
	struct tm day;

	if (o->duration && (!end || *end || days < 1 || days > 3660)) {
		say("notes-agenda --duration takes a number of days, 1 to 3660\n");
		return 2;
	}
	if (!localtime_r(&now, &day)) return 1;
	day.tm_hour = day.tm_min = day.tm_sec = 0;
	day.tm_isdst = -1;
	const time_t from = mktime(&day);
	day.tm_mday += (int)days;
	day.tm_isdst = -1;
	const time_t to = mktime(&day);
	const int rc = fzn_rpc_agenda(&g_call, (int64_t)from, (int64_t)to, g_rows, sizeof g_rows / sizeof g_rows[0],
	                              &count, &total);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (size_t i = 0; i < count; i++) {
		const time_t s = (time_t)g_rows[i].start, e = (time_t)g_rows[i].end;
		struct tm st, et;
		char when[64], until[16], safe[2 * sizeof g_rows[0].title + 1];

		if (!localtime_r(&s, &st) || !localtime_r(&e, &et)) continue;
		strftime(when, sizeof when, g_rows[i].all_day ? "%a %d %b, all day" : "%a %d %b %H:%M", &st);
		if (!g_rows[i].all_day && e != s) strftime(until, sizeof until, "-%H:%M", &et);
		else until[0] = '\0';
		/* --ids: the note's id and the start in seconds first, what
		 * notes-skip and notes-alarm-put-off name it by (sec 1670). */
		if (o->ids) {
			print_hex(g_rows[i].id, sizeof g_rows[i].id);
			printf(" %lld ", (long long)g_rows[i].start);
		}
		printf("%s%s  %s%s%s%s\n", when, until, g_rows[i].type == FZN_NOTE_TYPE_TASK ? "[task] " : "",
		       fzn_rpc_tty_escape(g_rows[i].title, g_rows[i].title_len, safe, sizeof safe),
		       g_rows[i].type == FZN_NOTE_TYPE_PERSON ? "'s birthday" : "",
		       g_rows[i].cancelled ? " (cancelled)" : "");
	}
	if (!total) printf("nothing in the next %ld day(s)\n", days);
	else if (count < total) printf("... %zu more\n", total - count);
	return 0;
}

/* ---- who may log in, secs 1737 and 1745 ---- */

static const char *login_audience(const cli_opts_t *o) {
	return o->audience && *o->audience ? o->audience : "network";
}

/* WHO, a name without a source the estate's own kind, as logins_view takes
 * it: 1, or 0 with it said. */
static int login_who(const cli_opts_t *o, char *out, size_t cap) {
	if (!o->name || !*o->name) {
		say("--name says who, as alice\n");
		return 0;
	}
	const int n = snprintf(out, cap, "%s%s", strchr(o->name, ':') ? "" : "login:", o->name);
	if (n < 0 || (size_t)n >= cap) {
		say("that name is too long\n");
		return 0;
	}
	return 1;
}

/* A PASSWORD FROM THE TERMINAL, not shown, or one line of a pipe; never an
 * argument, which every user of the machine can read. 1, or 0 for none. */
static int secret_read(const char *ask, char *out, size_t cap) {
#ifndef _WIN32
	struct termios was, quiet;
	const int tty = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &was) == 0;
	if (tty) {
		quiet = was;
		quiet.c_lflag &= ~(tcflag_t)ECHO;
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
		fputs(ask, stderr);
	}
#endif
	const char *got = fgets(out, (int)cap, stdin);
#ifndef _WIN32
	if (tty) {
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &was);
		fputc('\n', stderr);
	}
#endif
	const size_t n = got ? strlen(out) : 0;
	/* CUT SHORT is another password, so a line that did not fit is none. */
	if (!n || (out[n - 1] != '\n' && !feof(stdin))) {
		say("no password was given, or one past %zu bytes\n", cap - 2);
		return 0;
	}
	if (out[n - 1] == '\n') out[n - 1] = '\0';
	if (!out[0]) {
		say("no password was given\n");
		return 0;
	}
	return 1;
}

/* EVERY ROW THERE IS, sec 2163: `ask` over `rows`, a pointer kept between
 * commands' calls with its `room`, asked again with more until some is left over,
 * since a call that filled its table does not say whether that was all. `n` is
 * how many, `rc` how it went. */
static void rows_room(void **rows, size_t *room, size_t want, size_t size) {
	size_t grown = *room ? *room * 2 : 64;
	void *more;
	if (want <= *room) return;
	if (grown < want) grown = want;
	if (!(more = realloc(*rows, grown * size))) {
		say("out of memory for %zu rows\n", grown);
		exit(3);
	}
	*rows = more;
	*room = grown;
}
#define EVERY_ROW(rc, rows, room, n, ...) \
	do { \
		rows_room((void **)&(rows), &(room), (n) + 1, sizeof *(rows)); \
		(rc) = __VA_ARGS__; \
	} while ((rc) == FZN_RPC_OK && (n) >= (room))

#define CLI_LOGINS_MAX 4096u

static int do_login_list(const cli_opts_t *o) {
	fzn_rpc_login_t *rows = calloc(CLI_LOGINS_MAX, sizeof *rows);
	fzn_rpc_login_certificate_t *certs = calloc(CLI_LOGINS_MAX, sizeof *certs);
	size_t n = 0, c = 0;
	int rc = rows && certs ? fzn_rpc_login_list(&g_call, login_audience(o), rows, CLI_LOGINS_MAX, &n)
	                       : FZN_RPC_ERR_STORAGE_IO;
	if (rc == FZN_RPC_OK) rc = fzn_rpc_login_certificates(&g_call, certs, CLI_LOGINS_MAX, &c);
	for (size_t i = 0; rc == FZN_RPC_OK && i < n; i++) {
		char who[2 * sizeof rows[0].principal + 1], what[2 * sizeof rows[0].attributes + 1];
		printf("%-32s %s\n", fzn_rpc_tty_escape(rows[i].principal, strlen(rows[i].principal), who, sizeof who),
		       fzn_rpc_tty_escape(rows[i].attributes, strlen(rows[i].attributes), what, sizeof what));
		for (size_t k = 0; k < c; k++) {
			char hex[65], label[2 * sizeof certs[0].label + 1];
			if (strcmp(certs[k].principal, rows[i].principal) != 0) continue;
			fzn_hex_encode(certs[k].sha256, 32, hex);
			printf("  %s  %s\n", hex,
			       fzn_rpc_tty_escape(certs[k].label, strlen(certs[k].label), label, sizeof label));
		}
	}
	if (rc == FZN_RPC_OK && !n) printf("nobody may log in to %s yet\n", login_audience(o));
	free(rows);
	free(certs);
	return rc == FZN_RPC_OK ? 0 : call_failed(rc);
}

/* WHETHER `who` HAS A LOGIN FOR `audience`: 1, 0, -1 with the node's
 * failure said (sec 1982: a password made for nobody, a login removed that
 * never was, both answered as done). `quiet`: 0 not said. */
static int login_in(const char *audience, const char *who, int quiet) {
	fzn_rpc_login_t *rows = calloc(CLI_LOGINS_MAX, sizeof *rows);
	size_t n = 0;
	const int rc = rows ? fzn_rpc_login_list(&g_call, audience, rows, CLI_LOGINS_MAX, &n) : FZN_RPC_ERR_STORAGE_IO;
	int found = 0;
	for (size_t i = 0; rc == FZN_RPC_OK && i < n && !found; i++) found = strcmp(rows[i].principal, who) == 0;
	free(rows);
	if (rc != FZN_RPC_OK) {
		(void)call_failed(rc);
		return -1;
	}
	if (!found && !quiet) {
		char safe[2 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1];
		say("%s has no login for %s: login-list --for %s lists who has, and login-add makes one\n",
		    fzn_rpc_tty_escape(who, strlen(who), safe, sizeof safe), audience, audience);
	}
	return found;
}

static int login_listed(const char *audience, const char *who) { return login_in(audience, who, 0); }

/* A PASSWORD IS THE PERSON'S, whichever logins they have: one is had where
 * `who` has a login for --for, the wifi's (network), the door's (config, or
 * what visit.audience names). 1, or 0 with it said. */
static int login_anywhere(const cli_opts_t *o, const char *who) {
	static fzn_rpc_config_get_resp_t door;
	const char *tried[4];
	size_t n = 0;
	if (o->audience && *o->audience) tried[n++] = o->audience;
	tried[n++] = "network";
	tried[n++] = "config";
	if (fzn_rpc_config_get(&g_call, "visit.audience", 14, &door) == FZN_RPC_OK && door.value[0]
	    && strcmp(door.value, "network") && strcmp(door.value, "config"))
		tried[n++] = door.value;
	for (size_t i = 0; i < n; i++) {
		const int in = login_in(tried[i], who, 1);
		if (in != 0) return in > 0;
	}
	char safe[2 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1];
	say("%s has no login for %s%sthe wifi or the door: login-add makes one, and --for AUDIENCE names another\n",
	    fzn_rpc_tty_escape(who, strlen(who), safe, sizeof safe), o->audience && *o->audience ? o->audience : "",
	    o->audience && *o->audience ? ", " : "");
	return 0;
}

static int do_login_change(const cli_opts_t *o, int remove) {
	char who[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], safe[2 * sizeof who];
	if (!login_who(o, who, sizeof who)) return 1;
	if (remove && login_listed(login_audience(o), who) != 1) return 1;
	const int rc = remove ? fzn_rpc_login_remove(&g_call, login_audience(o), who)
	                      : fzn_rpc_login_set(&g_call, login_audience(o), who, o->carries ? o->carries : "");
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("%s may %slog in to %s\n", fzn_rpc_tty_escape(who, strlen(who), safe, sizeof safe),
	       remove ? "no longer " : "", login_audience(o));
	return 0;
}

static int do_login_password(const cli_opts_t *o, int try_it) {
	char who[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], safe[2 * sizeof who], password[130],
	     why[FZN_RPC_LOGIN_WHY_MAX + 1] = "";
	int admit = 0;
	if (!login_who(o, who, sizeof who)) return 1;
	if (!try_it && !login_anywhere(o, who)) return 1;
	const int make = !try_it && o->value && strcmp(o->value, "new") == 0;
	if (make && !fzn_rpc_password_make(password)) {
		say("no randomness to make a password of\n");
		return 1;
	}
	if (!make && !secret_read("password: ", password, sizeof password)) return 1;
	const int rc = try_it ? fzn_rpc_login_ask(&g_call, login_audience(o), who, password, &admit, why, sizeof why)
	                      : fzn_rpc_login_password(&g_call, who, password);
	if (make && rc == FZN_RPC_OK) printf("%s\n", password);
	memset(password, 0, sizeof password);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	fzn_rpc_tty_escape(who, strlen(who), safe, sizeof safe);
	if (make) return 0;
	if (!try_it) {
		printf("%s has a new password\n", safe);
		return 0;
	}
	if (admit < 0) {
		printf("%s was not tried: %s\n", safe, why);
		return 3;
	}
	printf("%s would be %s%s%s\n", safe, admit ? "let in" : "refused", admit || !why[0] ? "" : ": ",
	       admit ? "" : why);
	return admit ? 0 : 2;
}

static int do_login_device_remove(const cli_opts_t *o) {
	uint8_t sha256[32];
	if (!o->id || strlen(o->id) != 64 || fzn_hex_decode(o->id, sha256, sizeof sha256) != 0) {
		say("--id is the device's fingerprint, 64 hex digits, as login-list prints it\n");
		return 2;
	}
	const int rc = fzn_rpc_login_certificate_remove(&g_call, sha256);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("that device can no longer log in\n");
	return 0;
}

static int do_notes_tasks(const cli_opts_t *o) {
	const int all = o->kind && !strcmp(o->kind, "all");
	size_t count = 0, total = 0;

	if (o->kind && !all) {
		say("notes-tasks --kind takes all\n");
		return 2;
	}
	const int rc = fzn_rpc_tasks(&g_call, all, g_rows, sizeof g_rows / sizeof g_rows[0], &count, &total);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (size_t i = 0; i < count; i++) {
		char when[32] = "no due day", safe[2 * sizeof g_rows[0].title + 1];

		if (g_rows[i].all_day) {
			const time_t d = (time_t)g_rows[i].start;
			struct tm dt;

			if (localtime_r(&d, &dt)) strftime(when, sizeof when, "due %a %d %b %Y", &dt);
		}
		/* A SUBTASK INDENTED under its parent, sec 1669, eight levels at most. */
		printf("%*s%s %-22s %s\n", 2 * (g_rows[i].depth > 8 ? 8 : (int)g_rows[i].depth), "",
		       g_rows[i].end ? "[x]" : "[ ]", when,
		       fzn_rpc_tty_escape(g_rows[i].title, g_rows[i].title_len, safe, sizeof safe));
	}
	if (!total) printf("no tasks%s\n", all ? "" : " to do");
	else if (count < total) printf("... %zu more\n", total - count);
	return 0;
}

/* notes-people, sec 1646: the address book, a line an entry -- its name,
 * then its email and phone where it has them. */
static int do_notes_people(const cli_opts_t *o) {
	static fzn_rpc_person_row_t people[4096];
	size_t count = 0, total = 0;

	const int rc = fzn_rpc_people(&g_call, people, sizeof people / sizeof people[0], &count, &total);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (size_t i = 0; i < count; i++) {
		static char name[2 * sizeof people[0].name + 1], email[2 * sizeof people[0].email + 1],
		        phone[2 * sizeof people[0].phone + 1];

		if (o->ids) {
			char hex[65];

			fzn_hex_encode(people[i].id, 32, hex);
			printf("%s ", hex);
		}
		printf("%s", people[i].name_len ? fzn_rpc_tty_escape(people[i].name, people[i].name_len, name, sizeof name)
		                                : "(no name)");
		if (people[i].email_len)
			printf("  %s", fzn_rpc_tty_escape(people[i].email, people[i].email_len, email, sizeof email));
		if (people[i].phone_len)
			printf("  %s", fzn_rpc_tty_escape(people[i].phone, people[i].phone_len, phone, sizeof phone));
		printf("\n");
	}
	if (!total) printf("the address book is empty\n");
	else if (count < total) printf("... %zu more\n", total - count);
	return 0;
}

/* notes-mail, sec 1653: the mail, newest first, a line a message -- N where
 * it is unread (sec 1693), as mutt marks new mail, F where it is flagged
 * (sec 1698), its date in local time, its sender and its subject. */
static int do_notes_mail(const cli_opts_t *o) {
	static fzn_rpc_mail_row_t mail[4096];
	size_t count = 0, total = 0;
	const int threads = o->kind && !strcmp(o->kind, "threads");

	if (o->kind && !threads) {
		say("notes-mail --kind takes threads\n");
		return 2;
	}
	/* IN CONVERSATIONS, sec 1662: each reply under what it answers. */
	const int rc = threads ? fzn_rpc_mail_threads(&g_call, mail, sizeof mail / sizeof mail[0], &count, &total)
	                       : fzn_rpc_mail(&g_call, mail, sizeof mail / sizeof mail[0], &count, &total);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (size_t i = 0; i < count; i++) {
		static char from[2 * sizeof mail[0].from + 1], subject[2 * sizeof mail[0].subject + 1];
		char when[32] = "no date";
		const time_t d = (time_t)mail[i].date;
		struct tm dt;

		if (mail[i].date > 0 && localtime_r(&d, &dt)) strftime(when, sizeof when, "%Y-%m-%d %H:%M", &dt);
		if (o->ids) {
			char hex[65];

			fzn_hex_encode(mail[i].id, 32, hex);
			printf("%s  ", hex);
		}
		printf("%c%c %-16s  %*s%-24s  %s\n", mail[i].read ? ' ' : 'N', mail[i].flagged ? 'F' : ' ', when, (mail[i].depth > 8 ? 8 : mail[i].depth) * 2, "",
		       mail[i].from_len ? fzn_rpc_tty_escape(mail[i].from, mail[i].from_len, from, sizeof from) : "(no sender)",
		       mail[i].subject_len ? fzn_rpc_tty_escape(mail[i].subject, mail[i].subject_len, subject, sizeof subject)
		                           : "(no subject)");
	}
	if (!total) printf("no mail\n");
	else if (count < total) printf("... %zu more\n", total - count);
	return 0;
}

/* notes-mail-read, sec 1693: a mail marked read, or with --kind unread
 * unread, for every host of this user's. */
static int do_notes_mail_read(const cli_opts_t *o) {
	uint8_t id[32];
	int changed = 0;
	const int unread = o->kind && !strcmp(o->kind, "unread");

	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0) {
		say("notes-mail-read requires --id HEX (64 hex characters)\n");
		return 2;
	}
	if (o->kind && !unread) {
		say("notes-mail-read --kind takes unread\n");
		return 2;
	}
	const int rc = fzn_rpc_mail_read_set(&g_call, id, unread ? 0 : 1, &changed);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("%s%s\n", unread ? "unread" : "read", changed ? "" : ", as it was");
	return 0;
}

/* A SIZE a person reads: bytes, KiB or MiB. */
static const char *size_words(uint64_t n, char *out, size_t cap) {
	if (n < 1024u) snprintf(out, cap, "%llu bytes", (unsigned long long)n);
	else if (n < 1024u * 1024u) snprintf(out, cap, "%llu KiB", (unsigned long long)((n + 512u) / 1024u));
	else snprintf(out, cap, "%.1f MiB", (double)n / (1024.0 * 1024.0));
	return out;
}

/* A MAIL's ATTACHMENTS under its text, sec 1643: numbered as notes-part
 * takes them. */
static void print_mail_parts(const uint8_t id[32]) {
	static fzn_rpc_mail_part_t *parts;
	static size_t room;
	size_t count = 0, total = 0;
	int rc;

	EVERY_ROW(rc, parts, room, count, fzn_rpc_note_parts(&g_call, id, parts, room, &count, &total));
	if (rc != FZN_RPC_OK || !total)
		return;
	printf("\nattachments:\n");
	for (size_t i = 0; i < count; i++) {
		char safe[2 * sizeof parts[0].name + 1], tsafe[2 * sizeof parts[0].type + 1], size[32];

		printf("  %zu  %s (%s, %s)\n", i,
		       parts[i].name_len ? fzn_rpc_tty_escape(parts[i].name, parts[i].name_len, safe, sizeof safe)
		                         : "(unnamed)",
		       fzn_rpc_tty_escape(parts[i].type, strlen(parts[i].type), tsafe, sizeof tsafe),
		       parts[i].size == FZN_RPC_PART_SIZE_UNKNOWN ? "size not known here"
		                                                  : size_words(parts[i].size, size, sizeof size));
	}
	if (count < total) printf("  ... %zu more\n", total - count);
	printf("(notes-part --id ID --index N --out PATH saves one)\n");
}

/* notes-alarm-put-off, sec 1665: an item's alarms put off or dismissed
 * from the command line -- what a phone's notification runs once the app
 * that posted it is gone (fuzzypickles, inbox 20261204T1243Z). */
static int do_notes_alarm_put_off(const cli_opts_t *o) {
	uint8_t id[32];
	unsigned long long seconds = 0;

	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0) {
		say("notes-alarm-put-off requires --id HEX (64 hex characters)\n");
		return 2;
	}
	if (!o->seconds == !o->dismiss
	    || (o->seconds && (parse_count(o->seconds, 99999999u, &seconds) != 0 || seconds == 0))) {
		say("notes-alarm-put-off takes one of --seconds N (1 to 99999999) and --dismiss\n");
		return 2;
	}
	const int rc = fzn_rpc_alarm_put_off(&g_call, id, (uint32_t)seconds);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (seconds) printf("put off %llu seconds\n", seconds);
	else printf("dismissed\n");
	return 0;
}

/* notes-skip, sec 1670: one occurrence of a repeating event left out, by
 * its start in seconds since 1970. */
static int do_notes_skip(const cli_opts_t *o) {
	uint8_t id[32];
	unsigned long long start = 0;

	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0) {
		say("notes-skip requires --id HEX (64 hex characters)\n");
		return 2;
	}
	if (!o->start || parse_count(o->start, 999999999999ull, &start) != 0) {
		say("notes-skip requires --start SECONDS, the occurrence's start since 1970\n");
		return 2;
	}
	const int rc = fzn_rpc_occurrence_skip(&g_call, id, (int64_t)start);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("skipped\n");
	return 0;
}

/* notes-detach, sec 1684: one occurrence made an event of its own, named
 * as for notes-skip; the new event's id printed, to edit it by. */
static int do_notes_detach(const cli_opts_t *o) {
	uint8_t id[32], made[32];
	unsigned long long start = 0;
	char hex[65];

	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0) {
		say("notes-detach requires --id HEX (64 hex characters)\n");
		return 2;
	}
	if (!o->start || parse_count(o->start, 999999999999ull, &start) != 0) {
		say("notes-detach requires --start SECONDS, the occurrence's start since 1970\n");
		return 2;
	}
	const int rc = fzn_rpc_occurrence_detach(&g_call, id, (int64_t)start, made);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	fzn_hex_encode(made, 32, hex);
	printf("%s\n", hex);
	return 0;
}

/* notes-split, sec 1685: a series ended before one occurrence and a new
 * one made from it, named as for notes-skip; the new series' id printed. */
static int do_notes_split(const cli_opts_t *o) {
	uint8_t id[32], made[32];
	unsigned long long start = 0;
	char hex[65];

	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0) {
		say("notes-split requires --id HEX (64 hex characters)\n");
		return 2;
	}
	if (!o->start || parse_count(o->start, 999999999999ull, &start) != 0) {
		say("notes-split requires --start SECONDS, the occurrence's start since 1970\n");
		return 2;
	}
	const int rc = fzn_rpc_occurrence_split(&g_call, id, (int64_t)start, made);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	fzn_hex_encode(made, 32, hex);
	printf("%s\n", hex);
	return 0;
}

/* notes-merge, sec 1687: --from's address-book entry taken into --id's. */
static int do_notes_merge(const cli_opts_t *o) {
	uint8_t keep[32], other[32];

	if (!o->id || hex_decode(o->id, keep, sizeof(keep)) != 0 || !o->from || hex_decode(o->from, other, sizeof(other)) != 0) {
		say("notes-merge requires --id HEX and --from HEX (64 hex characters each)\n");
		return 2;
	}
	const int rc = fzn_rpc_person_merge(&g_call, keep, other);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("merged\n");
	return 0;
}

/* notes-part, sec 1643: one attachment written out alone, by the host --
 * a part set aside is a file only it can read. */
/* notes-history: a note's earlier versions, or one's text; notes-restore: one of them
 * made the note again, which keeps what it was as a version too. sec 1866. */
static int do_notes_history(const cli_opts_t *o, int restore) {
	fzn_rpc_note_version_t *rows = NULL;
	char path[] = "/tmp/fzn-version.XXXXXX", *text = NULL;
	unsigned long long index = 0;
	size_t count = 0, total = 0, len;
	uint64_t size = 0;
	uint8_t id[32];
	FILE *f = NULL;
	int fd, rc;

	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0 || (restore && !o->index)
	    || (o->index && parse_count(o->index, 1000000u, &index) != 0)) {
		say("%s requires --id HEX (64 hex characters)%s\n", restore ? "notes-restore" : "notes-history",
		    restore ? " and --index N, as notes-history numbers them" : "; --index N is a version's number");
		return 2;
	}
	if (!o->index) {
		size_t from = 0, i;

		rows = calloc(64u, sizeof(*rows));
		if (!rows) {
			say("out of memory\n");
			return 1;
		}
		do {
			rc = fzn_rpc_note_versions(&g_call, id, from, rows, 64u, &count, &total);
			for (i = 0; rc == FZN_RPC_OK && i < count; i++) {
				char when[24];

				printf("%zu  %s  by %s  ", from + i, utc_words(rows[i].ms / 1000u, when), rows[i].writer);
				cli_safe_t safe;
				printf("%s\n", rows[i].here ? cli_safe(rows[i].title, &safe) : "(not here yet)");
			}
			from += count;
		} while (rc == FZN_RPC_OK && count && from < total);
		free(rows);
		return rc == FZN_RPC_OK ? 0 : call_failed(rc);
	}
	rows = calloc(1u, sizeof(*rows));
	fd = mkstemp(path);
	if (!rows || fd < 0) {
		say("no file could be made in /tmp for the version\n");
		free(rows);
		return 1;
	}
	/* HOW MANY first: the node refuses a place past the last. */
	rc = fzn_rpc_note_versions(&g_call, id, 0u, rows, 1u, &count, &total);
	if (rc == FZN_RPC_OK && index < total) rc = fzn_rpc_note_versions(&g_call, id, (size_t)index, rows, 1u, &count, &total);
	else count = 0;
	if (rc == FZN_RPC_OK && !count) {
		say("there is no version %llu: notes-history lists %zu\n", index, total);
		rc = -1;
	} else if (rc == FZN_RPC_OK && (rc = fzn_rpc_note_version_write(&g_call, id, (size_t)index, path, &size)) == FZN_RPC_OK) {
		/* READ BY ITS NAME: the host may have put another file in this one's place. */
		f = fopen(path, "rb");
		text = malloc((size_t)size + 1u);
		len = f && text ? fread(text, 1u, (size_t)size, f) : 0u;
		if (len != size) {
			say("the version could not be read back\n");
			rc = -1;
		} else if (restore && len > FZN_RPC_NOTES_TEXT_MAX) {
			say("version %llu is %zu bytes, and an edit from here takes %d: restore it in the notebook\n", index, len,
			    (int)FZN_RPC_NOTES_TEXT_MAX);
			rc = -1;
		} else if (!restore) {
			rc = fwrite(text, 1u, len, stdout) == len ? FZN_RPC_OK : -1;
		} else {
			rc = fzn_rpc_notes_edit(&g_call, id, FZN_RPC_NOTES_EDIT_TITLE | FZN_RPC_NOTES_EDIT_TEXT, rows->title, strlen(rows->title), text, len);
			if (rc == FZN_RPC_OK) printf("restored version %llu; what it was is a version too\n", index);
		}
	}
	if (f) fclose(f);
	close(fd);
	(void)unlink(path);
	free(text);
	free(rows);
	return rc == FZN_RPC_OK ? 0 : rc == -1 ? 1 : call_failed(rc);
}

static int do_notes_part(const cli_opts_t *o) {
	uint8_t id[32];
	unsigned long long index = 0;
	char path[4096], cwd[4096];
	uint64_t size = 0;

	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0) {
		say("notes-part requires --id HEX (64 hex characters)\n");
		return 2;
	}
	if (!o->index || parse_count(o->index, 1000000u, &index) != 0) {
		say("notes-part requires --index N, as notes-show numbers the attachments\n");
		return 2;
	}
	if (!o->out || !o->out[0]) {
		say("notes-part requires --out PATH\n");
		return 2;
	}
	/* THE HOST TAKES AN ABSOLUTE PATH: a relative one is made so here,
	 * from where this was run. */
	if (o->out[0] == '/') {
		snprintf(path, sizeof path, "%s", o->out);
	} else if (!getcwd(cwd, sizeof cwd) || snprintf(path, sizeof path, "%s/%s", cwd, o->out) >= (int)sizeof path) {
		say("cannot make %s absolute\n", o->out);
		return 1;
	}
	const int rc = fzn_rpc_note_part_write(&g_call, id, (size_t)index, path, &size);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("wrote %llu bytes to %s\n", (unsigned long long)size, path);
	return 0;
}

/* notes-export-files, sec 2195: a folder and all under it as files a person
 * can read and another program take, `local/notes_out.h`. */
static int do_notes_export_files(const cli_opts_t *o) {
	fzn_notes_out_said_t said;
	uint8_t parent[32];
	char dir[4096], name[256] = "Notes";
	fzn_notes_out_t *out;
	int rc;

	memset(parent, 0, sizeof parent);
	if (o->parent && hex_decode(o->parent, parent, sizeof(parent)) != 0) {
		say("notes-export-files takes --parent HEX, the folder (64 hex characters)\n");
		return 2;
	}
	if (!o->out || !o->out[0]) {
		say("notes-export-files requires --out DIR\n");
		return 2;
	}
	if (!realpath(o->out, dir)) {
		say("cannot read %s: %s\n", o->out, strerror(errno));
		return 1;
	}
	if (o->parent) {
		fzn_rpc_note_open_t n;
		memset(&n, 0, sizeof n);
		rc = fzn_rpc_note_open(&g_call, NULL, parent, &n);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (n.title_len) snprintf(name, sizeof name, "%.*s", (int)n.title_len, n.title);
		fzn_rpc_note_open_release(&n);
	}
	out = fzn_notes_out_begin(&g_call, parent, dir, name, &said);
	if (!out) {
		say("nothing was exported: %s\n", said.why);
		return 1;
	}
	do {
		rc = fzn_notes_out_step(out, &said);
	} while (rc > 0);
	fzn_notes_out_end(out);
	printf("wrote %zu %s, %zu %s and %zu %s to %s\n", said.notes, said.notes == 1u ? "note" : "notes", said.files,
	       said.files == 1u ? "file" : "files", said.others, said.others == 1u ? "other item" : "other items", said.path);
	if (said.left) say("%zu not written: %s\n", said.left, said.names);
	if (rc < 0) say("stopped before the end: %s\n", said.why);
	return rc < 0 || said.left ? 1 : 0;
}

/* notes-export-mbox, sec 1655: a folder's mail as one mbox, written by the
 * host -- the parts it set aside are files only it can read. */
static int do_notes_export_mbox(const cli_opts_t *o) {
	uint8_t parent[32];
	char path[4096], cwd[4096];
	size_t written = 0, left_out = 0;
	uint64_t bytes = 0;

	if (!o->parent || hex_decode(o->parent, parent, sizeof(parent)) != 0) {
		say("notes-export-mbox requires --parent HEX, the folder (64 hex characters)\n");
		return 2;
	}
	if (!o->out || !o->out[0]) {
		say("notes-export-mbox requires --out PATH\n");
		return 2;
	}
	if (o->out[0] == '/') {
		snprintf(path, sizeof path, "%s", o->out);
	} else if (!getcwd(cwd, sizeof cwd) || snprintf(path, sizeof path, "%s/%s", cwd, o->out) >= (int)sizeof path) {
		say("cannot make %s absolute\n", o->out);
		return 1;
	}
	const int rc = fzn_rpc_notes_folder_write(&g_call, parent, FZN_RPC_FOLDER_MBOX, path, &written, &left_out, &bytes);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("wrote %zu %s, %llu bytes, to %s\n", written, written == 1u ? "mail" : "mails",
	       (unsigned long long)bytes, path);
	/* NAMED, NOT HIDDEN: a mail whose attachments are not on the host. */
	if (left_out)
		say("%zu %s not written: %s attachments are not on this host\n", left_out,
		    left_out == 1u ? "mail" : "mails", left_out == 1u ? "its" : "their");
	return left_out ? 1 : 0;
}

static int do_notes_export(const cli_opts_t *o, int ical) {
	static fzn_rpc_notes_list_resp_t v;
	static char card[2 * 256 * 1024];
	uint8_t parent[32], from[32];
	size_t i, written = 0, missing = 0;

	memset(from, 0, sizeof(from));
	if (!o->parent || hex_decode(o->parent, parent, sizeof(parent)) != 0) {
		say("%s requires --parent HEX, the folder (64 hex characters)\n",
		    ical ? "notes-export-ical" : "notes-export-vcard");
		return 2;
	}
	const int rc = fzn_rpc_notes_list(&g_call, parent, from, 0, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* A CALENDAR's EVENTS IN ONE VCALENDAR, sec 1626. */
	if (ical) printf("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//fuzznet//notes//EN\r\n");
	for (i = 0; i < v.count; i++) {
		fzn_rpc_note_open_t n;
		size_t len = 0;

		const uint16_t type = v.entries[i].content_type;

		/* A CALENDAR's EVENTS AND TASKS, sec 1629. */
		if (ical ? type != FZN_NOTE_TYPE_EVENT && type != FZN_NOTE_TYPE_TASK : type != FZN_NOTE_TYPE_PERSON) continue;
		memset(&n, 0, sizeof(n));
		if (fzn_rpc_note_open(&g_call, NULL, v.entries[i].id, &n) != FZN_RPC_OK || n.pending
		    || !(ical ? (type == FZN_NOTE_TYPE_TASK ? fzn_task_to_ical : fzn_event_to_ical)(
		                        (const uint8_t *)n.title, n.title_len, (const uint8_t *)n.labels, n.labels_len,
		                        (const uint8_t *)n.text, n.text_len, card, sizeof(card), &len)
		              : fzn_person_to_vcard((const uint8_t *)n.title, n.title_len, (const uint8_t *)n.labels,
		                                    n.labels_len, (const uint8_t *)n.text, n.text_len, card, sizeof(card),
		                                    &len))) {
			char tsafe[2 * FZN_RPC_PEER_TEXT_MAX + 1];

			say("not exported: %s\n",
			    fzn_rpc_tty_escape(v.entries[i].title, v.entries[i].title_len, tsafe, sizeof tsafe));
			missing++;
		} else if (fwrite(card, 1, len, stdout) != len) {
			fzn_rpc_note_open_release(&n);
			say("could not write to stdout\n");
			return 1;
		} else {
			written++;
		}
		fzn_rpc_note_open_release(&n);
	}
	if (ical) printf("END:VCALENDAR\r\n");
	if (v.truncated) say("the folder holds more than one listing carries; the rest were not exported\n");
	say("%zu %s exported%s\n", written,
	    ical ? (written == 1u ? "event" : "events") : (written == 1u ? "entry" : "entries"), missing ? ", some not" : "");
	return missing || v.truncated ? 1 : 0;
}

static int do_notes_empty_trash(void) {
	static fzn_rpc_notes_empty_trash_resp_t v;
	const int rc = fzn_rpc_notes_empty_trash(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/*
	 * QUEUED, NOT DELETED, and the wording matters. Erasure
	 * happens when the last of this user's devices has signed
	 * off, which may be days away; telling somebody their notes
	 * are gone when a switched-off laptop still holds them would
	 * be a lie they act on.
	 */
	if (v.queued == 0 && v.pending == 0) {
		printf("the trash is empty\n");
	} else {
		if (v.queued) printf("queued %zu note(s) for erasure\n", v.queued);
		if (v.pending)
			printf("%zu still waiting for your other devices to sign off\n",
			       v.pending);
	}
	return 0;
}

/* Sec 869's labels: set them when --labels is given, then print. */
static int do_notes_labels(const cli_opts_t *o) {
	uint8_t id[32];
	if (!o->id || hex_decode(o->id, id, sizeof(id)) != 0) {
		say("notes-labels requires --id HEX (64 hex characters)\n");
		return 2;
	}
	if (o->labels) {
		char wire[FZN_RPC_NOTES_LABELS_MAX], one[FZN_RPC_NOTES_LABELS_MAX];
		size_t used = 0, count = 0;
		/* SPLIT AT A COMMA NOT ESCAPED, sec 1702, as the window's labels
		 * field reads them (sec 1692): `\,` is a comma inside a label and a
		 * backslash takes any character after it as itself. */
		for (const char *at = o->labels;;) {
			size_t n = 0, a = 0, b;
			int escaped_end = 0;
			while (*at && *at != ',') {
				escaped_end = *at == '\\' && at[1];
				if (escaped_end) at++;
				if (n == sizeof one) {
					say("those labels are too long\n");
					return 1;
				}
				one[n++] = *at++;
			}
			/* Blanks at either end go, but not one escaped. */
			b = n;
			while (a < b && (one[a] == ' ' || one[a] == '\t')) a++;
			while (b > a && (one[b - 1] == ' ' || one[b - 1] == '\t') && !(b == n && escaped_end)) b--;
			if (b > a) {
				if (used + (count ? 1u : 0u) + (b - a) > sizeof wire) {
					say("those labels are too long\n");
					return 1;
				}
				if (count) wire[used++] = '\0';
				memcpy(wire + used, one + a, b - a);
				used += b - a;
				count++;
			}
			if (!*at) break;
			at++;
		}
		if (fzn_rpc_note_labels_set(&g_call, id, wire, used) != FZN_RPC_OK) {
			say("%s\n", g_call.error);
			return 1;
		}
	}
	static char held[FZN_RPC_NOTES_LABELS_MAX];
	size_t len = 0;
	uint32_t colour = 0;
	if (fzn_rpc_note_meta(&g_call, id, held, sizeof held, &len, &colour) != FZN_RPC_OK) {
		say("%s\n", g_call.error);
		return 1;
	}
	/* One label a line, so a label holding a comma reads as one. */
	for (size_t i = 0; i < len;) {
		const char *end = memchr(held + i, 0, len - i);
		const size_t one = end ? (size_t)(end - (held + i)) : len - i;
		char safe[2 * FZN_RPC_NOTES_LABELS_MAX + 1];
		printf("label: %s\n", fzn_rpc_tty_escape(held + i, one, safe, sizeof safe));
		i += one + 1;
	}
	if (!len) printf("no labels\n");
	return 0;
}

static int do_delivery(void) {
	static fzn_rpc_delivery_list_resp_t v;
	const int rc = fzn_rpc_delivery_list(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (v.count == 0) {
		/* Said positively rather than as an empty list: nothing
		 * outstanding is the good state, and a bare blank screen
		 * reads as a broken command. */
		printf("everything you have sent has been settled\n");
		return 0;
	}
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_delivery_entry_t *e = &v.entries[i];
		printf("%-16s ", e->peer_name);
		print_hex(e->commitment, sizeof(e->commitment));
		/* Two states, worded as what they mean to the reader rather
		 * than as flag names: one says nobody has it, the other says
		 * somebody does and their own devices have not finished. */
		printf("  %s  sent ", e->delivered ? "delivered, settling" : "not yet delivered");
		print_timestamp(e->first_sent);
		printf("  attempts %llu\n", (unsigned long long)e->attempts);
	}
	return 0;
}

/*
 * THE ONE SEARCH (fuzznet secs 1287-1294), as the window's Search page
 * asks it: fetch, then read the page until every host asked has answered
 * or been given up on -- at most 16 reads a quarter second apart, the
 * bound fuzznet's own view keeps, so a host that never answers costs four
 * seconds and is said, not waited on. One line a hit: where, when, the
 * words found (another person's, so escaped for the terminal).
 */
static const char *search_where(const char *store) {
	if (strcmp(store, "lines") == 0) return "line";
	if (strcmp(store, "notes") == 0) return "note";
	if (strcmp(store, "stickers") == 0) return "sticker";
	if (strcmp(store, "contacts") == 0) return "contact";
	if (strcmp(store, "files") == 0) return "file";
	return store;
}

/* WHOSE CONVERSATION A LINE FOUND IS IN, sec 1983: a hit's key opens with
 * the conversation as both ends key it (sec 1294) -- a group's id, or a
 * contact's key XOR this user's. `with NAME`, `in @GROUP`, or the key's
 * head where this host knows neither. */
static const char *search_conversation(const fzn_rpc_search_hit_t *h, char *out, size_t cap) {
	static fzn_rpc_status_resp_t me;
	static fzn_rpc_peer_list_resp_t peers;
	static fzn_rpc_group_list_resp_t groups;
	static int read_once, have_me, have_peers, have_groups;
	char hex[17];
	if (!read_once) {
		read_once = 1;
		have_me = fzn_rpc_status(&g_call, &me) == FZN_RPC_OK;
		have_peers = peer_list_active(&g_call, &peers) == FZN_RPC_OK;
		have_groups = fzn_rpc_group_list(&g_call, &groups) == FZN_RPC_OK;
	}
	if (h->key_len < 32) return NULL;
	for (size_t i = 0; have_groups && i < groups.count; i++)
		if (memcmp(groups.entries[i].chat_id, h->key, 32) == 0) {
			snprintf(out, cap, "in @%.*s", (int)groups.entries[i].name_len, groups.entries[i].name);
			return out;
		}
	uint8_t contact[32];
	for (size_t b = 0; b < 32; b++) contact[b] = (uint8_t)(h->key[b] ^ (have_me ? me.user_pubkey[b] : 0u));
	for (size_t i = 0; have_peers && i < peers.count; i++)
		if (memcmp(peers.entries[i].root_pubkey, contact, 32) == 0) {
			snprintf(out, cap, "with %.*s", (int)peers.entries[i].name_len, peers.entries[i].name);
			return out;
		}
	fzn_hex_encode(contact, 8, hex);
	snprintf(out, cap, "with %s", hex);
	return out;
}

static int do_search(const cli_opts_t *o) {
	if (!o->text || !*o->text) {
		say("search needs --text WORDS\n");
		return 2;
	}
	size_t asked = 0;
	/* AS TYPED, sec 1590: `kind:audio` a filter, `-kind:list` one left
	 * out, `bpm:120..130` a span, by the rule the window reads its box by
	 * (sec 1588) -- and a filter alone lists (sec 1582). */
	const size_t text_len = strlen(o->text);
	char *words = malloc(text_len + 1u), *where = malloc(4u * text_len + 16u);
	if (!words || !where || fzn_search_filter_typed(o->text, words, text_len + 1u, where, 4u * text_len + 16u) != 0) {
		free(words);
		free(where);
		say("search: those words could not be read\n");
		return 1;
	}
	int rc = fzn_rpc_search_fetch_where(&g_call, o->peer, words, where, NULL, &asked);
	free(words);
	free(where);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	static fzn_rpc_search_page_t page;
	for (int polls = 0;; polls++) {
		rc = fzn_rpc_search_get(&g_call, &page);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (page.answered + page.late >= page.asked || polls >= 15) break;
		const struct timespec quarter = {0, 250 * 1000 * 1000};
		nanosleep(&quarter, NULL);
	}
	for (size_t i = 0; i < page.count; i++) {
		const fzn_rpc_search_hit_t *h = &page.hits[i];
		char said[4 * sizeof h->snippet];
		printf("%-8s ", search_where(h->store));
		if (h->time_ms) print_timestamp(h->time_ms / 1000u);
		else printf("%-10s", "-");
		char whose[2 * FZN_RPC_PEER_NAME_MAX + 16], whose_safe[4 * FZN_RPC_PEER_NAME_MAX + 32];
		if (strcmp(h->store, "lines") == 0 && search_conversation(h, whose, sizeof whose))
			printf("  %s:", fzn_rpc_tty_escape(whose, strlen(whose), whose_safe, sizeof whose_safe));
		printf("  %s\n", fzn_rpc_tty_escape(h->snippet, h->snippet_len, said, sizeof said));
	}
	if (!page.count) printf("nothing found\n");
	if (page.answered + page.late < page.asked)
		printf("(%zu of %zu host(s) answered so far)\n", page.answered, page.asked);
	else if (page.late)
		printf("(%zu of %zu host(s) did not answer)\n", page.late, page.asked);
	if (page.partial) printf("(only the newest were searched)\n");
	if (page.more) printf("(more than these)\n");
	return 0;
}

/*
 * A page of the stored lines from --offset, cut here from every line the call
 * reads (fuzzypickles sec 171): --peer for one conversation, which the bare listing could
 * not show past a page of messages from anyone; --offset for an older page.
 */
/* ---- whom a group's line names, sec 2156 ---- */

/* A GROUP'S PEOPLE, kept for the lines of one listing. */
struct names_kept {
	fzn_rpc_person_t *people;
	size_t n;
	int asked;
};

static void names_ask(struct names_kept *k, const char *group) {
	if (k->asked) return;
	k->asked = 1;
	/* NOT TO BE HAD, a line says whom it names by its writer's word and the
	 * key's first digits. */
	(void)fzn_rpc_group_people(&g_call, group, strlen(group), &k->people, &k->n);
}

/* A GROUP'S WRITER OR VOTER AS A PERSON READS THEM, sec 2298: one who is no contact is listed by
 * the first 16 digits of their key, and is said here by what they call themselves, as the
 * windows say it -- `~Name`, and the digits after it where two say the same. */
static const char *writer_said(const char *name) {
	static fzn_rpc_name_row_t *rows;
	static size_t count;
	static int asked;
	static char out[FZN_RPC_PEER_NAME_MAX + 24];
	static const uint8_t own[32];
	const fzn_rpc_name_row_t *is = NULL;
	cli_safe_t n;
	if (strlen(name) != 16 || strspn(name, "0123456789abcdef") != 16) return name;
	if (!asked) {
		size_t room = 0;
		asked = 1;
		/* NOT TO BE HAD, the digits stand. */
		while (fzn_rpc_name_list(&g_call, rows, room, &count) == FZN_RPC_OK && count > room) {
			fzn_rpc_name_row_t *grown = realloc(rows, count * sizeof *rows);
			if (!grown) break;
			rows = grown;
			room = count;
		}
		if (count > room) count = room;
	}
	for (size_t i = 0; i < count; i++) {
		char digits[65];
		fzn_hex_encode(rows[i].key, 32, digits);
		if (memcmp(rows[i].key, own, 32) != 0 && memcmp(digits, name, 16) == 0) is = &rows[i];
	}
	if (!is) return name;
	int twice = 0;
	for (size_t i = 0; i < count; i++) twice |= &rows[i] != is && strcasecmp(rows[i].name, is->name) == 0;
	if (twice) snprintf(out, sizeof out, "~%s (%.4s)", cli_safe(is->name, &n), name);
	else snprintf(out, sizeof out, "~%s", cli_safe(is->name, &n));
	return out;
}

/* `line` as this user reads it: by its own names for whom it names, no marks. */
static void names_said(struct names_kept *k, const char *group, fzn_rpc_inbox_entry_t *line) {
	if (!fzn_rpc_names_somebody(line)) return;
	names_ask(k, group);
	(void)fzn_rpc_names_said(k->people, k->n, "you", line);
	line->text[line->text_len] = '\0';
}

/* THE WORDS TO A GROUP with whom they name by an `@` marked, into `out`: 0, or
 * the status to exit with, said. */
static int names_marked(const char *group, const char *words, char *out, size_t cap, size_t *n) {
	struct names_kept k = {NULL, 0, 0};
	const size_t len = strlen(words);
	*n = 0;
	if (len >= cap) return 0;
	if (group && strchr(words, '@')) {
		if (fzn_rpc_group_people(&g_call, group, strlen(group), &k.people, &k.n) != FZN_RPC_OK)
			say("nobody is named: the group's members could not be read (%s)\n", g_call.error);
		*n = fzn_rpc_names_mark(k.people, k.n, NULL, 0, words, len, out, cap);
		free(k.people);
		if (!*n) {
			say("that names more members than a line carries with its words: at most %u, and fewer the longer it is\n",
			    FZN_MESSAGE_NAMES_MAX);
			return 1;
		}
		return 0;
	}
	memcpy(out, words, len + 1);
	*n = len;
	return 0;
}

/* WHO HAS READ A LINE and who reacted, by this user's names, sec 2157. */
static int do_message_who(const cli_opts_t *o) {
	const char *to = o->to ? o->to : o->to_group;
	uint8_t id[16];
	char who[CLI_WHO_MAX + 2];
	if (!o->to == !o->to_group || !length_in(to, 1, CLI_WHO_MAX) || !o->id || strlen(o->id) != 32 ||
	    hex_decode(o->id, id, sizeof id) != 0) {
		say("message-who requires --to NAME or --to-group NAME, and --id HEX (32 hex, as inbox --ids or group-lines "
		    "prints it)\n");
		return 2;
	}
	snprintf(who, sizeof who, "%s%s", o->to_group ? "@" : "", to);
	fzn_rpc_line_people_t p;
	const int rc = fzn_rpc_line_people(&g_call, who, strlen(who), id, &p);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	for (size_t i = 0; i < p.reader_count; i++) {
		printf("read: %s", cli_safe(p.readers[i].name, &n));
		if (p.readers[i].by) {
			printf(" by ");
			print_inbox_timestamp(p.readers[i].by, p.readers[i].by);
		}
		printf("\n");
	}
	if (p.outgoing && !p.silent_known)
		printf("not known: who else it went to could not be read\n");
	else if (p.silent)
		printf("not known: %zu, who do not tell when they have read\n", p.silent);
	for (size_t i = 0; i < p.reaction_count; i++) {
		const fzn_rpc_line_reaction_t *r = &p.reactions[i];
		char safe[2 * sizeof r->reaction + 1];
		printf("%s: %s ", r->self ? "you" : cli_safe(r->name, &n),
		       fzn_rpc_tty_escape(r->reaction, r->reaction_len, safe, sizeof safe));
		print_inbox_timestamp(r->at, r->at);
		printf("\n");
	}
	if (!p.outgoing && !p.reaction_count) printf("(nobody has reacted to it)\n");
	fzn_rpc_line_people_release(&p);
	return 0;
}

/* THE LINES UNREAD THAT NAME THIS USER, newest first in each group: `@GROUP`,
 * the line's id as group-lines prints it, and whether it is told though the
 * group is muted. */
static int do_message_named(void) {
	static fzn_rpc_naming_line_t *lines;
	static size_t room;
	size_t count = 0;
	int rc;
	while ((rc = fzn_rpc_naming_lines(&g_call, lines, room, &count)) == FZN_RPC_OK && count > room) {
		fzn_rpc_naming_line_t *grown = realloc(lines, count * sizeof *lines);
		if (!grown) {
			say("no memory for %zu lines\n", count);
			return 1;
		}
		lines = grown;
		room = count;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	static fzn_rpc_group_list_resp_t groups;
	if ((rc = fzn_rpc_group_list(&g_call, &groups)) != FZN_RPC_OK) return call_failed(rc);
	if (count == 0) printf("(no unread line names you)\n");
	for (size_t k = 0; k < count; k++) {
		const char *name = "-";
		cli_safe_t n;
		for (size_t i = 0; i < groups.count; i++)
			if (memcmp(groups.entries[i].chat_id, lines[k].key, 32) == 0) name = groups.entries[i].name;
		print_hex(lines[k].id, sizeof lines[k].id);
		printf(" @%s%s\n", cli_safe(name, &n), lines[k].tell ? "" : " (not told while it is muted)");
	}
	return 0;
}

/*
 * A REPLY, A REACTION, AN UNSEND, AN EDIT, by a line's id (fuzznet secs 1282,
 * 1284, 1783):
 * what the window and the terminal do to a chosen line, for a script or a
 * shell. The id is the one `inbox --ids` prints. A reply and a reaction
 * are lines of their own, written by fuzznet's message code and sent as
 * any line is; an unsend asks the node, which sends it only with
 * `message/unsend` on here, and the other end honours it for this user's
 * own line, within the hour, only where it is on there too.
 * A person's line by --to and the id `inbox --ids` prints; a group's by
 * --to-group and the id `group-lines` prints, sent as a group line, and an
 * unsend naming the group `@NAME` as the node reads one.
 */
static int do_message_act(const char *cmd, const cli_opts_t *o) {
	uint8_t id[16];
	const char *to = o->to ? o->to : o->to_group;
	if (!o->to == !o->to_group || !length_in(to, 1, CLI_WHO_MAX) || !o->id || strlen(o->id) != 32 ||
	    hex_decode(o->id, id, sizeof id) != 0) {
		say(
		        "%s requires %s NAME or --to-group NAME, and --id HEX (32 hex, as inbox --ids or "
		        "group-lines prints it)\n",
		        cmd, strcmp(cmd, "message-disown") == 0 ? "--contact" : "--to");
		return 2;
	}
	/* NOT FROM ME, sec 2062: a line a device this user took out sent in their name. */
	if (strcmp(cmd, "message-disown") == 0) {
		char who[CLI_WHO_MAX + 2];
		snprintf(who, sizeof who, "%s%s", o->to_group ? "@" : "", to);
		const int rc = fzn_rpc_message_disown(&g_call, who, strlen(who), id);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("asked %s to mark the line as not from you: each is asked at their next talk with your node\n",
		       o->to_group ? "the group's members who are your contacts" : who);
		return 0;
	}
	if (strcmp(cmd, "message-unsend") == 0) {
		char who[CLI_WHO_MAX + 2];
		snprintf(who, sizeof who, "%s%s", o->to_group ? "@" : "", to);
		const int rc = fzn_rpc_message_unsend(&g_call, who, strlen(who), id);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("asked %s to let the line go\n", who);
		return 0;
	}
	char out[FZN_MESSAGE_REPLY_HEAD_LEN + FZN_RPC_PEER_TEXT_MAX + 1], words[FZN_RPC_PEER_TEXT_MAX + 1];
	size_t n, words_len = 0;
	if (strcmp(cmd, "message-edit") == 0) {
		/* AN EDIT, sec 1783: one line, written by fuzznet's message code. */
		if (!o->text || !*o->text) {
			say("message-edit requires --text TEXT, the line's new words\n");
			return 2;
		}
		if (names_marked(o->to_group, o->text, words, sizeof words, &words_len)) return 1;
		n = fzn_message_edit_write(id, words, words_len, out, sizeof out);
		if (!n) {
			say("that edit is longer than a line carries\n");
			return 1;
		}
	} else if (strcmp(cmd, "message-reply") == 0) {
		if (!o->text || !*o->text) {
			say("message-reply requires --text TEXT\n");
			return 2;
		}
		if (names_marked(o->to_group, o->text, words, sizeof words, &words_len)) return 1;
		n = fzn_message_reply_write(id, words, words_len, out, sizeof out);
		if (!n) {
			say("that reply is longer than a line carries\n");
			return 1;
		}
	} else { /* message-react: --value the reaction, none to take one's back */
		const char *r = o->value ? o->value : "";
		n = fzn_message_reaction_write(id, r, strlen(r), out, sizeof out);
		if (!n) {
			say("a reaction is one short mark, at most %u bytes\n",
			        (unsigned)FZN_MESSAGE_REACTION_MAX);
			return 1;
		}
	}
	/* AN ANSWER WAITS as any line does; what is of another line does not (sec 2186). */
	if (o->later && strcmp(cmd, "message-reply") != 0) {
		say("--later is for a line of its own, or a message-reply\n");
		return 2;
	}
	if (!later_wanted(o)) return 2;
	const int rc = o->to_group ? fzn_rpc_group_send(&g_call, to, strlen(to), out, n)
	                           : fzn_rpc_message_send(&g_call, to, strlen(to), out, n);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	char said[CLI_WHO_MAX + 32];
	snprintf(said, sizeof said, "sent to %s%s", o->to_group ? "the group " : "", to);
	sent_said(said);
	return 0;
}

/* A LINE OF THE MESSAGE CODE'S SENT where --to or --to-group says. */
static int line_sent(const cli_opts_t *o, const char *text, size_t n) {
	const char *to = o->to ? o->to : o->to_group;
	const int rc = o->to_group ? fzn_rpc_group_send(&g_call, to, strlen(to), text, n)
	                           : fzn_rpc_message_send(&g_call, to, strlen(to), text, n);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	char said[CLI_WHO_MAX + 32];
	snprintf(said, sizeof said, "sent to %s%s", o->to_group ? "the group " : "", to);
	sent_said(said);
	return 0;
}

/* A POLL ASKED, sec 2272. */
static int do_message_poll(const cli_opts_t *o) {
	const char *to = o->to ? o->to : o->to_group;
	char out[FZN_MESSAGE_TEXT_MAX + 1];
	fzn_message_poll_t poll;
	if (!o->to == !o->to_group || !length_in(to, 1, CLI_WHO_MAX) || !o->text || !*o->text || o->poll_options < 2) {
		say("message-poll requires --to NAME or --to-group NAME, --text QUESTION, and --option TEXT at least twice\n");
		return 2;
	}
	memset(&poll, 0, sizeof poll);
	poll.any = o->several;
	poll.question = o->text;
	poll.question_len = strlen(o->text);
	poll.options = o->poll_options;
	for (size_t i = 0; i < o->poll_options; i++) {
		poll.option[i] = o->poll_option[i];
		poll.option_len[i] = strlen(o->poll_option[i]);
	}
	const size_t n = fzn_message_poll_write(&poll, out, sizeof out);
	if (!n) {
		say("that poll cannot be sent: each option is some words of at most %u bytes, no two the same, with no line\n"
		    "break and no space at either end, and the whole is at most %u bytes\n",
		    FZN_MESSAGE_POLL_OPTION_MAX, FZN_MESSAGE_TEXT_MAX);
		return 1;
	}
	if (!later_wanted(o)) return 2;
	return line_sent(o, out, n);
}

/* A POLL ANSWERED, READ OR ENDED, by its line's id: read first, so that a vote for what it
 * does not ask, or in one that has ended, is refused here and not sent to be passed over. */
static int do_message_vote(const char *cmd, const cli_opts_t *o) {
	const char *to = o->to ? o->to : o->to_group;
	const int end = strcmp(cmd, "message-poll-end") == 0;
	uint8_t id[16];
	char who[CLI_WHO_MAX + 2], out[FZN_MESSAGE_TEXT_MAX + 1];
	if (!o->to == !o->to_group || !length_in(to, 1, CLI_WHO_MAX) || !o->id || strlen(o->id) != 32 ||
	    hex_decode(o->id, id, sizeof id) != 0) {
		say("%s requires --to NAME or --to-group NAME, and --id HEX (32 hex, as inbox --ids or group-lines prints "
		    "it)\n", cmd);
		return 2;
	}
	snprintf(who, sizeof who, "%s%s", o->to_group ? "@" : "", to);
	fzn_rpc_poll_t p;
	fzn_message_poll_t poll;
	int rc = fzn_rpc_poll(&g_call, who, strlen(who), id, &p);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	(void)fzn_message_poll_parse(p.line.text, p.line.text_len, &poll);
	rc = 1;
	if (strcmp(cmd, "message-votes") == 0) {
		cli_safe_t n;
		char words[FZN_MESSAGE_TEXT_MAX + 1], safe[2 * sizeof words];
		printf("%s (%s%s)\n", fzn_rpc_tty_escape(poll.question, poll.question_len, safe, sizeof safe),
		       poll.any ? "several answers each" : "one answer each", p.ended ? ", ended" : "");
		for (size_t i = 0; i < poll.options; i++) {
			printf("%zu. %s: %zu", i + 1, fzn_rpc_tty_escape(poll.option[i], poll.option_len[i], safe, sizeof safe),
			       p.votes[i]);
			const char *sep = " (";
			for (size_t v = 0; v < p.voter_count; v++) {
				if (!(p.voters[v].choices >> i & 1u)) continue;
				printf("%s%s", sep, p.voters[v].self ? "you" : cli_safe(writer_said(p.voters[v].name), &n));
				sep = ", ";
			}
			printf("%s\n", p.votes[i] ? ")" : "");
		}
		rc = 0;
	} else if (p.ended) {
		say("that poll has ended\n");
	} else if (end && !p.line.outgoing) {
		say("that poll is not yours: whoever asked it ends it\n");
	} else if (end && !o->force) {
		say("once a poll has ended no vote counts any more; --force ends it\n");
		rc = 2;
	} else if (end) {
		rc = line_sent(o, out, fzn_message_poll_end_write(id, out, sizeof out));
	} else {
		/* AS IT IS WRITTEN IN THE LINE, and read as that is. */
		uint8_t of[16];
		uint32_t choices = 0;
		const size_t bare = fzn_message_vote_write(id, 0, out, sizeof out);
		const size_t n = o->choice ? bare + (size_t)snprintf(out + bare, sizeof out - bare, " %s", o->choice) : bare;
		if (o->choice && (n >= sizeof out || !fzn_message_vote_parse(out, n, of, &choices) ||
		                  !fzn_message_vote_fits(&poll, choices)))
			say("--choice is %s of that poll's options, 1 to %zu%s\n", poll.any ? "one or more" : "one", poll.options,
			    poll.any ? ", in rising order with commas between" : "");
		else rc = line_sent(o, out, n);
	}
	fzn_rpc_poll_release(&p);
	return rc;
}

/* HOW MANY LINES OF A CONVERSATION THIS USER KEEPS, by its name or key; 0 where that
 * would not read. */
static size_t kept_of(const char *to, const char *to_group) {
	fzn_rpc_kept_line_t *rows = NULL;
	size_t count = 0, n = 0;
	const char *who = to ? to : to_group;
	if (fzn_rpc_kept_lines(&g_call, &rows, &count) != FZN_RPC_OK) return 0;
	for (size_t i = 0; i < count; i++) {
		char hex[65];
		fzn_hex_encode(rows[i].key, 32, hex);
		n += rows[i].group == (to_group != NULL) && (!strcmp(rows[i].name, who) || !strcmp(hex, who));
	}
	free(rows);
	return n;
}

/* A LINE DELETED, OR A CONVERSATION CLEARED, for this user alone (fuzznet secs 2158 and
 * 2159). A LINE BY THE ID a listing gives, whichever way it went: ids are drawn at
 * random, so no two lines share one. A CLEAR cannot be taken back, so it says what it
 * would do and does it with --force. */
static int do_message_let_go(const char *cmd, const cli_opts_t *o) {
	const int clear = strcmp(cmd, "message-clear") == 0;
	const char *to = o->to ? o->to : o->to_group;
	uint8_t id[16];
	char who[CLI_WHO_MAX + 2];
	if (!o->to == !o->to_group || !length_in(to, 1, CLI_WHO_MAX) ||
	    (!clear && (!o->id || strlen(o->id) != 32 || hex_decode(o->id, id, sizeof id) != 0))) {
		say("%s requires --to NAME or --to-group NAME%s\n", cmd,
		    clear ? "" : ", and --id HEX (32 hex, as inbox --ids or group-lines prints it)");
		return 2;
	}
	snprintf(who, sizeof who, "%s%s", o->to_group ? "@" : "", to);
	if (clear && !o->force) {
		say("message-clear deletes every line and call with %s up to now, on all your devices, and cannot be undone. "
		    "They keep theirs. Give --force to do it\n",
		    to);
		return 1;
	}
	int rc = clear ? fzn_rpc_conversation_clear(&g_call, who, strlen(who))
	               : fzn_rpc_message_let_go(&g_call, who, strlen(who), 0, id);
	if (!clear && rc != FZN_RPC_OK) {
		const int own = fzn_rpc_message_let_go(&g_call, who, strlen(who), 1, id);
		if (own == FZN_RPC_OK) rc = own;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(clear ? "cleared here; your other devices follow as they are heard from\n"
	             : "deleted here; your other devices follow as they are heard from\n");
	/* WHAT A CLEAR LEAVES, sec 2185. */
	const size_t kept = clear ? kept_of(o->to, o->to_group) : 0;
	if (kept) printf("%zu line(s) of it that you keep stay, in message-kept\n", kept);
	return 0;
}

/* A LINE KEPT, OR NO LONGER (fuzznet sec 2185), by the id a listing gives, whichever way it
 * went. */
static int do_message_keep(const char *cmd, const cli_opts_t *o) {
	const int on = strcmp(cmd, "message-keep") == 0;
	const char *to = o->to ? o->to : o->to_group;
	uint8_t id[16];
	char who[CLI_WHO_MAX + 2];
	if (!o->to == !o->to_group || !length_in(to, 1, CLI_WHO_MAX) || !o->id || strlen(o->id) != 32 ||
	    hex_decode(o->id, id, sizeof id) != 0) {
		say("%s requires --to NAME or --to-group NAME, and --id HEX (32 hex, as inbox --ids, group-lines or "
		    "message-kept prints it)\n",
		    cmd);
		return 2;
	}
	snprintf(who, sizeof who, "%s%s", o->to_group ? "@" : "", to);
	int rc = FZN_RPC_OK;
	if (on) {
		rc = fzn_rpc_message_keep(&g_call, who, strlen(who), 0, id, 1);
		if (rc != FZN_RPC_OK && rc != FZN_RPC_ERR_NOT_AUTHORIZED) {
			const int own = fzn_rpc_message_keep(&g_call, who, strlen(who), 1, id, 1);
			if (own == FZN_RPC_OK || own == FZN_RPC_ERR_NOT_AUTHORIZED) rc = own;
		}
	} else {
		/* ONE NOT KEPT IS NOTHING TO LET GO, so both ways are asked. */
		rc = fzn_rpc_message_keep(&g_call, who, strlen(who), 0, id, 0);
		if (rc == FZN_RPC_OK) rc = fzn_rpc_message_keep(&g_call, who, strlen(who), 1, id, 0);
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(on ? "kept, until message-keep-no-more; your other devices follow as they are heard from\n"
	          : "kept no more; your other devices follow as they are heard from\n");
	return 0;
}

/* A VOICE MESSAGE HEARD (fuzznet sec 2360), by the id a listing gives. */
static int do_message_heard(const cli_opts_t *o) {
	const char *to = o->to ? o->to : o->to_group;
	uint8_t id[16];
	char who[CLI_WHO_MAX + 2];
	if (!o->to == !o->to_group || !length_in(to, 1, CLI_WHO_MAX) || !o->id || strlen(o->id) != 32 ||
	    hex_decode(o->id, id, sizeof id) != 0) {
		say("message-heard requires --to NAME or --to-group NAME, and --id HEX (32 hex, as inbox --ids or "
		    "group-lines prints it)\n");
		return 2;
	}
	snprintf(who, sizeof who, "%s%s", o->to_group ? "@" : "", to);
	const int rc = fzn_rpc_message_heard(&g_call, who, strlen(who), id);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("heard; your other devices follow as they are heard from, and nobody else is told\n");
	return 0;
}

/* WHAT IS SAID AFTER A VOICE MESSAGE nobody has listened to yet (fuzznet sec 2360): nothing of any
 * other line, of one that came before it was kept, or from a node that does not say. */
static const char *heard_said(const fzn_rpc_inbox_entry_t *e) {
	static int silent;
	fzn_attachment_t a;
	size_t len = 0;
	const char *own = fzn_message_own_text(e->text, e->text_len, &len);
	uint8_t heard = 1;
	if (silent || e->outgoing || e->stime < FZN_ATTACHMENT_HEARD_SINCE_MS / 1000u || !fzn_attachment_parse(own, len, &a) ||
	    !fzn_attachment_voice(a.name, a.name_len))
		return "";
	silent = fzn_rpc_heard_in(&g_call, e->sender_host_pubkey, (const uint8_t(*)[16])e->commitment, 1, &heard) != FZN_RPC_OK;
	return silent || heard ? "" : "  (not heard yet)";
}

/* A LINE'S WORDS, and what is said of it besides: a file's name, size and reference. */
#define CLI_SHOWN_MAX (FZN_RPC_PEER_TEXT_MAX + 384)
static const char *line_shown(const char *text, char *out, size_t cap);

/* THE LINES KEPT (fuzznet sec 2185), last kept first. */
static int do_message_kept(void) {
	fzn_rpc_kept_line_t *rows = NULL;
	size_t count = 0;
	const int rc = fzn_rpc_kept_lines(&g_call, &rows, &count);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!count) printf("(nothing kept)\n");
	struct names_kept names = {NULL, 0, 0};
	const uint8_t *of = NULL;
	for (size_t i = 0; i < count; i++) {
		const fzn_rpc_kept_line_t *k = &rows[i];
		static fzn_rpc_inbox_entry_t e;
		char safe[2 * (CLI_SHOWN_MAX) + 1], shown[CLI_SHOWN_MAX];
		char where[2 * 64 + 1], name[4 * sizeof k->name], sender[4 * sizeof k->sender];
		print_hex(k->id, sizeof k->id);
		printf(" ");
		print_timestamp(k->stime_ms / 1000u);
		/* WHOSE CONVERSATION, by its key where nobody here is called anything any more. */
		if (k->name_len) fzn_rpc_tty_escape(k->name, k->name_len, name, sizeof name);
		else fzn_hex_encode(k->key, 32, name);
		snprintf(where, sizeof where, "%.120s", name);
		printf(" %s%s%s", k->outgoing ? "-> " : "<- ", k->group ? "@" : "", where);
		if (k->group && (k->outgoing || k->sender_len))
			printf(" %s", k->outgoing ? "you" : writer_said(fzn_rpc_tty_escape(k->sender, k->sender_len, sender, sizeof sender)));
		if (!k->readable) {
			printf(": (its words have not come to this device yet)\n");
			continue;
		}
		memset(&e, 0, sizeof e);
		e.text_len = k->text_len < sizeof e.text ? k->text_len : sizeof e.text - 1;
		memcpy(e.text, k->text, e.text_len);
		/* A GROUP'S PEOPLE asked once for each run of its lines. */
		if (!of || memcmp(of, k->key, 32) != 0) {
			free(names.people);
			memset(&names, 0, sizeof names);
			of = k->key;
		}
		if (k->group && k->name_len) names_said(&names, k->name, &e);
		line_shown(e.text, shown, sizeof shown);
		printf(": %s%s\n", fzn_rpc_tty_escape(shown, strlen(shown), safe, sizeof safe),
		       k->here ? "" : " (no longer in the conversation)");
	}
	free(names.people);
	free(rows);
	return 0;
}

/* HOW LONG LINES STAY (fuzznet sec 2160), as a person writes a time: a number and m, h, d
 * or w, or `off`. 0 with `*out` in seconds. */
static int fade_read(const char *text, uint32_t *out) {
	char *end = NULL;
	unsigned long n;
	*out = 0;
	if (strcmp(text, "off") == 0) return 0;
	if (text[0] < '0' || text[0] > '9' || strlen(text) > 7) return -1;
	n = strtoul(text, &end, 10);
	n *= *end == 'm' ? 60ul : *end == 'h' ? 3600ul : *end == 'd' ? 86400ul : *end == 'w' ? 604800ul : 0ul;
	if (!n || end[1] || n < FZN_MESSAGE_FADE_MIN_S || n > FZN_MESSAGE_FADE_MAX_S) return -1;
	*out = (uint32_t)n;
	return 0;
}

static const char *fade_words(uint32_t s, char out[32]) {
	const uint32_t unit = s % 86400u == 0 ? 86400u : s % 3600u == 0 ? 3600u : s % 60u == 0 ? 60u : 1u;
	snprintf(out, 32, "%lu %s%s", (unsigned long)(s / unit),
	         unit == 86400u ? "day" : unit == 3600u ? "hour" : unit == 60u ? "minute" : "second", s == unit ? "" : "s");
	return out;
}

static int do_message_fade(const cli_opts_t *o) {
	const char *to = o->to ? o->to : o->to_group;
	char who[CLI_WHO_MAX + 2], span[32];
	uint32_t mine = 0, theirs = 0;
	uint64_t theirs_at = 0;
	int rc;
	if (!o->to == !o->to_group || !length_in(to, 1, CLI_WHO_MAX) || (o->value && fade_read(o->value, &mine) != 0)) {
		say("message-fade requires --to NAME or --to-group NAME; --value is a time from 5m to a year, as 1h, 1d or 1w, "
		    "or off\n");
		return 2;
	}
	snprintf(who, sizeof who, "%s%s", o->to_group ? "@" : "", to);
	if (o->value) {
		rc = fzn_rpc_fade_set(&g_call, who, strlen(who), mine);
		if (rc != FZN_RPC_OK) return call_failed(rc);
	}
	rc = fzn_rpc_fade_get(&g_call, who, strlen(who), &mine, &theirs, &theirs_at);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (mine) printf("your devices: lines go %s after they are written\n", fade_words(mine, span));
	else printf("your devices: lines stay\n");
	if (!theirs_at) printf("%s: nothing said\n", o->to_group ? "the group's admins" : "their devices");
	else if (theirs)
		printf("%s: said to go after %s, which nothing can hold them to\n",
		       o->to_group ? "the group's admins" : "their devices", fade_words(theirs, span));
	else printf("%s: said to stay\n", o->to_group ? "the group's admins" : "their devices");
	return 0;
}

/* THE LINE PINNED for everybody, sec 2277: read, or said by a line of this user's. */
static int do_message_pin_line(const cli_opts_t *o) {
	const char *to = o->to ? o->to : o->to_group;
	const int off = o->value && strcmp(o->value, "off") == 0;
	uint8_t id[16];
	char who[CLI_WHO_MAX + 2], out[64];
	fzn_rpc_pinned_t p;
	if (!o->to == !o->to_group || !length_in(to, 1, CLI_WHO_MAX) || (o->value && (!off || o->id)) ||
	    (o->id && (strlen(o->id) != 32 || hex_decode(o->id, id, sizeof id) != 0))) {
		say("message-pin-line requires --to NAME or --to-group NAME; --id HEX (32 hex, as inbox --ids or group-lines prints it)\n"
		    "pins that line, and --value off none any more\n");
		return 2;
	}
	if (o->id || off) return line_sent(o, out, fzn_message_pin_write(off ? NULL : id, out, sizeof out));
	snprintf(who, sizeof who, "%s%s", o->to_group ? "@" : "", to);
	const int rc = fzn_rpc_pinned_line(&g_call, who, strlen(who), &p);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!p.is) {
		printf("no line is pinned\n");
		return 0;
	}
	char shown[CLI_SHOWN_MAX], safe[2 * sizeof shown];
	print_hex(p.id, sizeof p.id);
	line_shown(p.text, shown, sizeof shown);
	printf(" %s: %s\n", p.outgoing ? "yours" : "theirs",
	       p.text_len ? fzn_rpc_tty_escape(shown, strlen(shown), safe, sizeof safe) : "(its words have not come to this device yet)");
	return 0;
}

/* A CONVERSATION BY ITS NAME, as the window keys its rows (sec 1766): a
 * contact's root key for --to, a group's id for --to-group. A name two of
 * them share is refused, and the key taken instead (sec 893) -- 64 hex, or
 * the 48 message-muted prints, which is all of it a mute is kept by. 0 with
 * `key` filled, or the status to exit with, said. */
static int conversation_key(const cli_opts_t *o, const char *cmd, uint8_t key[32]) {
	const char *name = o->to ? o->to : o->to_group;
	if (!o->to == !o->to_group || !length_in(name, 1, CLI_WHO_MAX)) {
		say("%s requires --to NAME or --to-group NAME\n", cmd);
		return 2;
	}
	const size_t len = strlen(name);
	size_t found = 0;
	if (o->to_group) {
		static fzn_rpc_group_list_resp_t groups;
		const int rc = fzn_rpc_group_list(&g_call, &groups);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		for (size_t i = 0; i < groups.count; i++)
			if (groups.entries[i].name_len == len && memcmp(groups.entries[i].name, name, len) == 0 &&
			    found++ == 0)
				memcpy(key, groups.entries[i].chat_id, 32);
	} else {
		static fzn_rpc_peer_list_resp_t peers;
		const int rc = peer_list_active(&g_call, &peers);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		for (size_t i = 0; i < peers.count; i++)
			if (peers.entries[i].name_len == len && memcmp(peers.entries[i].name, name, len) == 0 &&
			    found++ == 0)
				memcpy(key, peers.entries[i].root_pubkey, 32);
	}
	cli_safe_t n;
	if (found > 1) {
		say("%zu %s here are named %s: give its key instead (%s prints it)\n", found,
		    o->to_group ? "groups" : "contacts", cli_safe(name, &n), o->to_group ? "group-list" : "peer-list");
		return 1;
	}
	if (found == 1) return 0;
	memset(key, 0, 32);
	if ((len == 64 && hex_decode(name, key, 32) == 0) || (len == 48 && hex_decode(name, key, 24) == 0)) return 0;
	say("no %s here is named %s\n", o->to_group ? "group" : "contact", cli_safe(name, &n));
	return 1;
}

/* A CONVERSATION WRITTEN OUT (fuzznet sec 1991): the node writes it, so a
 * relative --out is made whole against this directory first, and a file
 * there already is said before anything is asked, as file-save says it. */
static int do_message_export(const cli_opts_t *o) {
	const char *to = o->to ? o->to : o->to_group;
	if (!o->to == !o->to_group || !length_in(to, 1, CLI_WHO_MAX) || !o->out || !o->out[0]) {
		say("message-export requires --to NAME or --to-group NAME, and --out PATH\n");
		return 2;
	}
	struct stat there;
	if (stat(o->out, &there) == 0) {
		say("%s is there already: message-export writes a new file, so name another\n", o->out);
		return 1;
	}
	char path[1025], cwd[1025], who[CLI_WHO_MAX + 2];
	if (o->out[0] == '/')
		snprintf(path, sizeof path, "%s", o->out);
	else if (!getcwd(cwd, sizeof cwd) || snprintf(path, sizeof path, "%s/%s", cwd, o->out) >= (int)sizeof path) {
		say("--out is too long a path\n");
		return 2;
	}
	snprintf(who, sizeof who, "%s%s", o->to_group ? "@" : "", to);
	size_t lines = 0;
	uint64_t bytes = 0;
	const int rc = fzn_rpc_message_export(&g_call, who, strlen(who), path, strlen(path), &lines, &bytes);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	printf("%zu line(s), %llu bytes, written to %s\n", lines, (unsigned long long)bytes, cli_safe(path, &n));
	return 0;
}

/* " until 2026-12-28 08:00", by this machine's clock; "" for good. */
static const char *mute_end(uint64_t left_s, char *out, size_t cap) {
	const time_t at = time(NULL) + (time_t)left_s;
	struct tm t;
	if (!left_s || !localtime_r(&at, &t) || !strftime(out, cap, " until %Y-%m-%d %H:%M", &t)) out[0] = '\0';
	return out;
}

/* MUTED, on every device of the user's or with --here on this one alone, or not (secs 1766
 * and 2180): its lines come and are counted as ever, and light nothing that notifies. */
static int do_message_mute(const char *cmd, const cli_opts_t *o) {
	uint8_t key[32];
	const int on = strcmp(cmd, "message-mute") == 0;
	const int bad = conversation_key(o, cmd, key);
	if (bad) return bad;
	/* FOR A TIME, sec 2153: a count and d, h, m or s, as a setting's is. */
	uint64_t for_s = 0;
	if (o->audience
	    && (!on || !fzn_schema_duration((const uint8_t *)o->audience, strlen(o->audience), 1, FZN_RPC_MUTE_FOR_MAX, &for_s))) {
		say(on ? "message-mute --for takes a time such as 1h, 8h, 30m or 7d, a year at the most\n"
		       : "message-unmute takes no --for\n");
		return 2;
	}
	int here = o->here;
	const int rc = !here ? fzn_rpc_mute_all(&g_call, key, on, (uint32_t)for_s, &here)
	               : on  ? fzn_rpc_mute_for(&g_call, key, (uint32_t)for_s)
	                     : fzn_rpc_mute(&g_call, key, 0);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	char end[48];
	printf("%s%s is %s%s on %s\n", o->to_group ? "@" : "", cli_safe(o->to ? o->to : o->to_group, &n),
	       on ? "muted" : "not muted", mute_end(for_s, end, sizeof end), here ? "this device" : on ? "all your devices" : "any of your devices");
	return 0;
}

/* KEPT AT THE TOP of a window's list, or not (sec 2145). */
static int do_message_pin(const char *cmd, const cli_opts_t *o) {
	uint8_t key[32];
	const int on = strcmp(cmd, "message-pin") == 0;
	const int bad = conversation_key(o, cmd, key);
	if (bad) return bad;
	const int rc = fzn_rpc_mark(&g_call, FZN_RPC_MARK_PINNED, key, on);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	printf("%s%s is kept at the top on %s of your devices\n", o->to_group ? "@" : "",
	       cli_safe(o->to ? o->to : o->to_group, &n), on ? "all" : "none");
	return 0;
}

/* PUT AWAY, on every device of the user's, or brought back (sec 2168). */
static int do_message_away(const char *cmd, const cli_opts_t *o) {
	uint8_t key[32];
	const int on = strcmp(cmd, "message-put-away") == 0;
	const int bad = conversation_key(o, cmd, key);
	if (bad) return bad;
	const int rc = fzn_rpc_away(&g_call, key, on);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	printf("%s%s is %s on all your devices\n", o->to_group ? "@" : "", cli_safe(o->to ? o->to : o->to_group, &n),
	       on ? "put away" : "back in the list");
	return 0;
}

enum { FLAGGED_MUTED, FLAGGED_PINNED, FLAGGED_AWAY, FLAGGED_THROUGH };

/* WHAT IS MUTED HERE, or kept at the top or put away, a line each: the contact's name, or a group's as @NAME,
 * then the key it is kept by. One nobody here is named for -- a contact since
 * removed -- is listed by its key alone, which message-unmute takes. */
static int do_message_flagged(int what) {
	const int pinned = what != FLAGGED_MUTED;
	static uint8_t (*keys)[24];
	static fzn_rpc_mute_row_t *mutes;
	static size_t room;
	size_t count = 0;
	int rc;
	while ((rc = what == FLAGGED_AWAY ? fzn_rpc_away_list(&g_call, keys, room, &count)
	             : pinned ? fzn_rpc_marked_list(&g_call, what == FLAGGED_THROUGH ? FZN_RPC_MARK_THROUGH : FZN_RPC_MARK_PINNED, keys, room, &count)
	                      : fzn_rpc_mutes_list(&g_call, mutes, room, &count)) == FZN_RPC_OK && count > room) {
		void *grown = pinned ? realloc(keys, count * sizeof *keys) : realloc(mutes, count * sizeof *mutes);
		if (!grown) {
			say("no memory for %zu conversations\n", count);
			return 1;
		}
		if (pinned) keys = grown;
		else mutes = grown;
		room = count;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* WHICH OF THE MUTED ON THIS DEVICE ALONE, sec 2180; a node of before it does not say. */
	size_t n_here = 0;
	uint8_t (*here)[24] = what == FLAGGED_MUTED && count ? malloc(count * sizeof *here) : NULL;
	if (here && (fzn_rpc_muted_here_list(&g_call, here, count, &n_here) != FZN_RPC_OK || n_here > count)) n_here = 0;
	static fzn_rpc_peer_list_resp_t peers;
	static fzn_rpc_group_list_resp_t groups;
	if ((rc = fzn_rpc_peer_list(&g_call, &peers)) != FZN_RPC_OK ||
	    (rc = fzn_rpc_group_list(&g_call, &groups)) != FZN_RPC_OK) {
		free(here);
		return call_failed(rc);
	}
	if (count == 0) printf("(nothing %s)\n", what == FLAGGED_AWAY ? "put away" : what == FLAGGED_THROUGH ? "let through" : pinned ? "pinned" : "muted");
	for (size_t k = 0; k < count; k++) {
		const uint8_t *key = pinned ? keys[k] : mutes[k].key;
		const char *name = NULL;
		int group = 0;
		for (size_t i = 0; !name && i < groups.count; i++)
			if (memcmp(groups.entries[i].chat_id, key, 24) == 0) name = groups.entries[i].name, group = 1;
		for (size_t i = 0; !name && i < peers.count; i++)
			if (memcmp(peers.entries[i].root_pubkey, key, 24) == 0) name = peers.entries[i].name;
		cli_safe_t n;
		char end[48];
		printf("%s%-16s key=", group ? "@" : "", name ? cli_safe(name, &n) : "-");
		print_hex(key, 24);
		int only = 0;
		for (size_t i = 0; i < n_here && !only; i++) only = memcmp(here[i], key, 24) == 0;
		printf("%s%s\n", mute_end(pinned ? 0u : mutes[k].left_s, end, sizeof end), only ? " (this device only)" : "");
	}
	free(here);
	return 0;
}

/* DO NOT DISTURB, sec 2288. */

static const char *const DAY_WORDS[7] = {"mon", "tue", "wed", "thu", "fri", "sat", "sun"};

/* `weekdays`, `weekend` or `mon,tue`, every day where none is said; 0 for what is none. */
static unsigned days_said(const char *s) {
	unsigned days = 0;
	if (!s) return 0x7fu;
	if (strcmp(s, "weekdays") == 0) return 0x1fu;
	if (strcmp(s, "weekend") == 0) return 0x60u;
	for (;;) {
		unsigned i;
		for (i = 0; i < 7 && strncmp(s, DAY_WORDS[i], 3) != 0; i++)
			;
		if (i == 7 || (s[3] && s[3] != ',')) return 0;
		days |= 1u << i;
		if (!s[3]) return days;
		s += 4;
	}
}

static int do_quiet_set(int on, const cli_opts_t *o) {
	uint64_t for_s = 0;
	if (o->audience && (!on || !fzn_schema_duration((const uint8_t *)o->audience, strlen(o->audience), 1, FZN_RPC_MUTE_FOR_MAX, &for_s))) {
		say(on ? "quiet --for takes a time such as 1h, 8h, 30m or 7d, a year at the most\n" : "quiet-off takes no --for\n");
		return 2;
	}
	const int rc = fzn_rpc_quiet_set(&g_call, on, (uint32_t)for_s, o->here);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* AS IT WILL BE, which hours that hold by then make later than what was asked for. */
	fzn_rpc_quiet_t q;
	if (on && for_s && !o->here && fzn_rpc_quiet(&g_call, NULL, &q) == FZN_RPC_OK && q.left_s > for_s) for_s = q.left_s;
	char end[48];
	printf("%s%s on %s\n", on ? "do not disturb" : "heard again", mute_end(for_s, end, sizeof end), o->here ? "this device" : "all your devices");
	return 0;
}

static int do_quiet_hours(int on, const cli_opts_t *o) {
	uint8_t key[32];
	const int one = o->to || o->to_group;
	unsigned a = 0, b = 0, c = 0, d = 0;
	char past;
	const unsigned days = on ? days_said(o->days) : 0u;
	if (on && (!o->hours || sscanf(o->hours, "%2u:%2u-%2u:%2u%c", &a, &b, &c, &d, &past) != 4 || a > 23 || b > 59 || c > 23 || d > 59)) {
		say("quiet-hours takes --hours HH:MM-HH:MM, as 22:00-07:00\n");
		return 2;
	}
	if (on && !days) {
		say("quiet-hours --days takes weekdays, weekend, or days such as mon,tue\n");
		return 2;
	}
	const int bad = one ? conversation_key(o, on ? "quiet-hours" : "quiet-hours-off", key) : 0;
	if (bad) return bad;
	const int rc = fzn_rpc_quiet_hours(&g_call, one ? key : NULL, a * 60 + b, c * 60 + d, days);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	printf("%s%s %s\n", o->to_group ? "@" : "", one ? cli_safe(o->to ? o->to : o->to_group, &n) : "everybody",
	       on ? "is quiet in those hours on all your devices" : "has no quiet hours");
	return 0;
}

static int do_quiet_through(int on, const cli_opts_t *o) {
	uint8_t key[32];
	const int bad = conversation_key(o, on ? "quiet-through" : "quiet-not-through", key);
	if (bad) return bad;
	const int rc = fzn_rpc_mark(&g_call, FZN_RPC_MARK_THROUGH, key, on);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	printf("%s%s is %s\n", o->to_group ? "@" : "", cli_safe(o->to ? o->to : o->to_group, &n),
	       on ? "heard though everybody is quiet" : "quiet when everybody is");
	return 0;
}

static int do_quiet_show(void) {
	fzn_rpc_quiet_t q;
	char end[48];
	const int rc = fzn_rpc_quiet(&g_call, NULL, &q);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (q.why == FZN_RPC_QUIET_HEARD) printf("heard%s\n", q.next_s ? mute_end(q.next_s, end, sizeof end) : "");
	else printf("do not disturb%s%s\n", mute_end(q.left_s, end, sizeof end), q.why == FZN_RPC_QUIET_HOURS ? ", by its hours" : q.here ? ", this device only" : "");
	if (q.days) {
		printf("hours %02u:%02u-%02u:%02u", q.from / 60, q.from % 60, q.to / 60, q.to % 60);
		for (unsigned i = 0; q.days != 0x7fu && i < 7; i++)
			if (q.days >> i & 1u) printf(" %s", DAY_WORDS[i]);
		printf("\n");
	}
	printf("heard all the same:\n");
	return do_message_flagged(FLAGGED_THROUGH);
}

/* TYPING TO A CONTACT, or stopped (sec 1785): said once, as a client says it
 * every FZN_RPC_TYPING_AGAIN_S; nothing goes where message/typing says not. */
static int do_message_typing(const char *cmd, const cli_opts_t *o) {
	uint8_t key[32];
	int sent = 0;
	const int bad = conversation_key(o, cmd, key);
	if (bad) return bad;
	const int typing = strcmp(cmd, "message-typing") == 0;
	/* A GROUP'S, sec 1796: carried by its line rounds, a few seconds a hop. */
	const int rc = (o->to_group ? fzn_rpc_typing_group : fzn_rpc_typing)(&g_call, key, typing, &sent);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	const char *who = cli_safe(o->to_group ? o->to_group : o->to, &n);
	if (!sent)
		printf("not told: message.typing is off for %s%s\n", who,
		       o->to_group ? ", or the group has more members than are told" : "");
	else
		printf("%s told you %s\n", who, typing ? "are typing" : "stopped");
	return 0;
}

/* WHO IS TYPING TO THIS USER NOW, a line each: the contact's name, then its
 * key; with --to-group NAME, the members typing in that group (sec 1796),
 * named as this user's contacts. */
static int do_message_typing_list(const cli_opts_t *o) {
	static uint8_t (*keys)[32];
	static size_t room;
	uint8_t group[32];
	size_t count = 0;
	int rc;
	if (o->to_group) {
		const int bad = conversation_key(o, "message-typing-list", group);
		if (bad) return bad;
	}
	while ((rc = o->to_group ? fzn_rpc_typing_group_list(&g_call, group, keys, room, &count)
	                         : fzn_rpc_typing_list(&g_call, keys, room, &count))
	               == FZN_RPC_OK &&
	       count > room) {
		uint8_t(*grown)[32] = realloc(keys, count * sizeof *keys);
		if (!grown) {
			say("no memory for %zu typing\n", count);
			return 1;
		}
		keys = grown;
		room = count;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	static fzn_rpc_peer_list_resp_t peers;
	if ((rc = fzn_rpc_peer_list(&g_call, &peers)) != FZN_RPC_OK) return call_failed(rc);
	if (count == 0) printf("(nobody is typing)\n");
	for (size_t k = 0; k < count; k++) {
		const char *name = NULL;
		for (size_t i = 0; !name && i < peers.count; i++)
			if (memcmp(peers.entries[i].root_pubkey, keys[k], 32) == 0) name = peers.entries[i].name;
		cli_safe_t n;
		printf("%-16s is typing key=", name ? cli_safe(name, &n) : "-");
		print_hex(keys[k], 32);
		printf("\n");
	}
	return 0;
}

/* A group's lines, each with its id first, newest last as the node lists
 * them: what message-reply, -react and -unsend --to-group name a line by.
 * group-history-show reads one member's stream by sequence and carries no
 * id. */
/* A LINE AS A PERSON READS IT, sec 1983: a reaction, a reply, an edit and
 * a file said in words -- `reacts +1 to ID`, `replies to ID: WORDS`,
 * `edits ID: WORDS`, `file NAME (SIZE): REF` -- each with the line's whole
 * id as `inbox --ids` prints it, and a file with the reference file-save
 * takes; any other line as it came. Escaped for the terminal after. */
static const char *line_shown(const char *text, char *out, size_t cap) {
	const size_t len = strlen(text);
	uint8_t id[FZN_MESSAGE_ID_LEN];
	char hex[2 * FZN_MESSAGE_ID_LEN + 1];
	size_t at = 0, mark = 0;
	char said[CLI_SHOWN_MAX - 64], size[32];
	fzn_attachment_t a;
	const char *rest = NULL;
	const char *head = NULL;
	uint32_t fade = 0;
	if (fzn_message_fade_parse(text, len, &fade)) {
		if (fade) snprintf(out, cap, "says lines from here on go from their writer's devices after %s", fade_words(fade, size));
		else snprintf(out, cap, "says lines from here on stay on their writer's devices");
		return out;
	}
	/* A POLL, A VOTE AND AN END, sec 2272: the options by the numbers message-vote takes. */
	fzn_message_poll_t poll;
	uint32_t choices = 0;
	if (fzn_message_poll_parse(text, len, &poll)) {
		size_t n = (size_t)snprintf(out, cap, "asks %.*s", (int)poll.question_len, poll.question);
		for (size_t i = 0; i < poll.options && n < cap; i++)
			n += (size_t)snprintf(out + n, cap - n, " %zu. %.*s", i + 1, (int)poll.option_len[i], poll.option[i]);
		return out;
	}
	if (fzn_message_vote_parse(text, len, id, &choices)) {
		const size_t from = sizeof(FZN_MESSAGE_VOTE_SCHEME) + 2u * FZN_MESSAGE_ID_LEN;
		fzn_hex_encode(id, sizeof id, hex);
		if (choices) snprintf(out, cap, "votes %s in %s", text + from, hex);
		else snprintf(out, cap, "takes back a vote in %s", hex);
		return out;
	}
	/* SOMEBODY INTRODUCED, sec 2284: contact-meet takes the line's id. */
	uint8_t root[32];
	const char *person = NULL;
	size_t person_len = 0;
	if (fzn_message_person_parse(text, len, root, &person, &person_len)) {
		snprintf(out, cap, "introduces %.*s", (int)person_len, person);
		return out;
	}
	const int pins = fzn_message_pin_parse(text, len, id);
	if (pins) {
		fzn_hex_encode(id, sizeof id, hex);
		if (pins == 1) snprintf(out, cap, "pins %s", hex);
		else snprintf(out, cap, "unpins the line at the top");
		return out;
	}
	if (fzn_message_poll_end_parse(text, len, id)) {
		fzn_hex_encode(id, sizeof id, hex);
		snprintf(out, cap, "ends the poll %s", hex);
		return out;
	}
	if (fzn_message_reaction_parse(text, len, id, &at, &mark)) {
		fzn_hex_encode(id, sizeof id, hex);
		if (mark) snprintf(out, cap, "reacts %.*s to %s", (int)mark, text + at, hex);
		else snprintf(out, cap, "takes back a reaction to %s", hex);
		return out;
	}
	if (fzn_message_reply_parse(text, len, id, &at)) head = "replies to";
	else if (fzn_message_edit_parse(text, len, id, &at)) head = "edits";
	rest = head ? text + at : text;
	memset(&a, 0, sizeof a);
	if (fzn_attachment_parse(rest, strlen(rest), &a)) {
		const char *space = strchr(rest, ' ');
		const size_t words_at = fzn_message_caption_at(rest, strlen(rest));
		/* ITS WORDS LAST, sec 2290, past the one word the reference is: nobody's words can
		 * pass for what stands before them. */
		snprintf(said, sizeof said, "file %s (%s): %.*s%s%s", a.name, size_words(a.size, size, sizeof size),
		         (int)(space ? (size_t)(space - rest) : strlen(rest)), rest, rest[words_at] ? " -- " : "", rest + words_at);
		rest = said;
	}
	if (!head) {
		snprintf(out, cap, "%s", rest);
		return out;
	}
	fzn_hex_encode(id, sizeof id, hex);
	snprintf(out, cap, "%s %s: %s", head, hex, rest);
	return out;
}

static int do_group_lines(const cli_opts_t *o) {
	/* BY ITS ID TOO, as group-send is: the call asks in binary by one. */
	if (!o->group || (!length_in(o->group, 1, FZN_RPC_PEER_NAME_MAX) && strlen(o->group) != 64u)) {
		say("group-lines requires --group NAME|ID\n");
		return 2;
	}
	unsigned long long off = 0;
	if (o->offset && parse_count(o->offset, 0xFFFFFFFFull, &off) != 0) {
		say("--offset must be a count of lines\n");
		return 2;
	}
	/* A PAGE FROM --offset, sec 2007: the newest 100 were all it read, and
	 * it said nothing of the rest. */
	static fzn_rpc_group_line_t lines[FZN_RPC_INBOX_MAX_ENTRIES];
	size_t count = 0;
	int more = 0;
	const int rc = fzn_rpc_group_lines_page(&g_call, o->group, strlen(o->group), (size_t)off, lines,
	                                        FZN_RPC_INBOX_MAX_ENTRIES, &count, &more);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (count == 0) printf("(no lines)\n");
	struct names_kept names = {NULL, 0, 0};
	for (size_t i = 0; i < count; i++) {
		const fzn_rpc_inbox_entry_t *e = &lines[i].line;
		names_said(&names, o->group, &lines[i].line);
		char safe[2 * (CLI_SHOWN_MAX) + 1], shown[CLI_SHOWN_MAX];
		line_shown(e->text, shown, sizeof shown);
		print_hex(e->commitment, sizeof e->commitment);
		printf(" %s%s: %s", e->outgoing ? "-> " : "<- ", e->outgoing ? "you" : writer_said(e->sender_name),
		       fzn_rpc_tty_escape(shown, strlen(shown), safe, sizeof safe));
		/* WHO HAS READ ONE'S OWN, where they tell it (sec 1273, sec 2046). */
		if (e->outgoing && lines[i].read_by) printf(" (read by %u)", lines[i].read_by);
		printf("%s\n", heard_said(e));
	}
	free(names.people);
	if (more) printf("(older lines: --offset %llu)\n", off + (unsigned long long)count);
	return 0;
}

static int do_inbox(const cli_opts_t *o) {
	const char *peer = o->peer ? o->peer : "";
	unsigned long long off = 0;
	if (o->offset && parse_count(o->offset, 0xFFFFFFFFull, &off) != 0) {
		say("--offset must be a count of messages\n");
		return 2;
	}
	if (strlen(peer) > CLI_WHO_MAX) {
		say("failed to build request\n");
		return 1;
	}
	/* THE PAGE ASKED FROM --offset, sec 2007: the newest 100 were read and
	 * paged here, so --offset 100 was empty however many were kept, and
	 * --offset 80 said nothing of what was older. */
	static fzn_rpc_inbox_entry_t lines[FZN_RPC_INBOX_PAGE_MAX];
	size_t count = 0;
	int more = 0;
	const int rc = fzn_rpc_inbox_page(&g_call, peer, strlen(peer), (size_t)off, lines, FZN_RPC_INBOX_PAGE_MAX,
	                                  &count, &more);
	if (rc != FZN_RPC_OK) return peer[0] == '@' ? who_failed(rc, NULL, peer + 1) : peer[0] ? who_failed(rc, peer, NULL)
	                                                                               : call_failed(rc);
	if (count == 0) {
		printf("(inbox empty)\n");
	}
	static const uint8_t no_id[16];
	struct names_kept names = {NULL, 0, 0};
	for (size_t i = 0; i < count; i++) {
		const fzn_rpc_inbox_entry_t *e = &lines[i];
		if (peer[0] == '@') names_said(&names, peer + 1, &lines[i]);
		/* --ids: each line's id first, what message-reply, -react and
		 * -unsend name it by. Asked for, so the listing scripts read keeps
		 * its shape; a line older than the field has none, and says so. */
		if (o->ids) {
			if (memcmp(e->commitment, no_id, sizeof no_id) == 0) printf("%-32s ", "(no id)");
			else print_hex(e->commitment, sizeof e->commitment);
			if (memcmp(e->commitment, no_id, sizeof no_id) != 0) printf(" ");
		}
		print_inbox_timestamp(e->stime, e->rtime);
		/* An arrow rather than a name for one's own messages: "you"
		 * would be a name a contact could also have, and the two
		 * directions have to be unmistakable in a log that now
		 * carries both. */
		const char *dir = e->outgoing ? " -> " : " <- ";
		/* SENT IN THIS USER'S NAME FROM A DEVICE THEY TOOK OUT, told back by the contact
		 * (fuzznet sec 2043): never said as theirs. */
		/* AND ONE THAT CAME IN WHICH ITS WRITER'S PERSON SAID WAS NOT THEIRS (sec 2062). */
		const char *whose = e->outgoing && e->state == FZN_RPC_LINE_TAKEN_OUT
		                            ? "  (sent from a device you took out, not by you)"
		                    : !e->outgoing && e->state == FZN_RPC_LINE_DISOWNED
		                            ? "  (its sender says a device they took out sent it, not they)"
		                            : "";
		/* The message text is peer-supplied and only UTF-8-validated,
		 * so a control character in it would reach this plain terminal
		 * live (fuzzypickles sec 28's display side); render it caret-safe. The name
		 * is an allowlist identifier and needs no escaping. */
		char safe[2 * (CLI_SHOWN_MAX) + 1], shown[CLI_SHOWN_MAX];
		line_shown(e->text, shown, sizeof shown);
		fzn_rpc_tty_escape(shown, strlen(shown), safe, sizeof safe);
		if (e->sender_name_len > 0) {
			printf("%s%s: %s%s%s\n", dir, writer_said(e->sender_name), safe, whose, heard_said(e));
		} else {
			printf("%s", dir);
			print_hex(e->sender_host_pubkey, sizeof(e->sender_host_pubkey));
			printf(": %s%s%s\n", safe, whose, heard_said(e));
		}
	}
	free(names.people);
	if (more)
		printf("(older messages: --offset %llu)\n", off + (unsigned long long)count);
	return 0;
}

static int do_log_show(void) {
	static fzn_rpc_log_show_resp_t v;
	const int rc = fzn_rpc_log_show(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (v.count == 0) {
		printf("(no log entries)\n");
	}
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_log_entry_t *e = &v.entries[i];
		char safe[2 * FZN_RPC_PEER_TEXT_MAX + 1];
		printf("%llu %s\n", (unsigned long long)e->seq,
		       fzn_rpc_tty_escape(e->text, strlen(e->text), safe, sizeof safe));
	}
	return 0;
}

/* The tier public unless --private: the dedup it buys is the point of the
 * tier, and its cost -- that someone holding a candidate file can confirm you
 * serve it -- only bites content worth hiding. */
static int do_blob_add(const cli_opts_t *o) {
	if (!o->file) {
		say("blob-add requires --file PATH\n");
		return 2;
	}
	if (!length_in(o->file, 1, FZN_RPC_BLOB_PATH_MAX)) {
		say("path is empty or too long\n");
		return 1;
	}
	static fzn_rpc_blob_add_resp_t v;
	const int rc = blob_add_stepped(o->file, o->private_tier ? FZN_RPC_BLOB_TIER_PRIVATE : FZN_RPC_BLOB_TIER_PUBLIC, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* Root and key printed together and labelled as one thing:
	 * the root alone names the ciphertext and is what a peer is
	 * asked for, but without the key it decrypts to nothing. For
	 * a private blob this pair is the ONLY way it ever travels,
	 * since a private blob is not discoverable by id. */
	printf("root: ");
	print_hex(v.root, sizeof(v.root));
	printf("\nkey:  ");
	print_hex(v.key, sizeof(v.key));
	printf("\nreference (give this to a recipient): ");
	print_hex(v.root, sizeof(v.root));
	print_hex(v.key, sizeof(v.key));
	printf("\n%llu bytes in %llu leaves\n", (unsigned long long)v.byte_len,
	       (unsigned long long)v.leaf_count);
	return 0;
}

/* A PAST CALL, said on a line of its own: when it was rung, and what became of it
 * with `name`, a group's where GROUP. */
static void past_said(const fzn_rpc_call_past_t *p, const char *name, int group) {
	const time_t at = (time_t)p->started;
	struct tm tm;
	char when[32] = "unknown";
	char said[160];
	if (p->started) {
		fzn_rpc_gmtime(&at, &tm);
		strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S UTC", &tm);
	}
	/* NO WORDS, NO GARBAGE: a call the words could not be made
	 * for is said as one, rather than as an unwritten buffer. */
	/* A GROUP'S said as the group's (sec 1984), and who rang it
	 * where the node says (sec 2054). */
	char caller[FZN_RPC_PEER_NAME_MAX + 1] = "";
	if (group && p->has_caller) fzn_rpc_user_name(&g_call, p->caller, caller, sizeof caller);
	if ((group ? fzn_rpc_call_past_group_caller_words(p, name, caller, said, sizeof said)
	           : fzn_rpc_call_past_words(p, name, said, sizeof said))
	    < 0)
		snprintf(said, sizeof said, "a call");
	printf("%s  %s\n", when, said);
}

/* CALLS (fuzznet secs 1017-1028): rung, answered and hung up from here; the
 * media is a client's to carry, and this one carries none. */
static int do_call(const char *cmd, const cli_opts_t *o) {
	/* A CONTACT'S PAST CALLS (sec 1255), so one missed while
	 * nothing was looking is still found. */
	if (strcmp(cmd, "call-history") == 0) {
		/* EVERYBODY'S, sec 2155, where no --peer is given: each
		 * conversation's in one list, newest first. */
		if (!o->peer) {
			uint32_t from = 0;
			for (;;) {
				fzn_rpc_call_past_of_t all[50];
				size_t n = 0;
				const int rc = fzn_rpc_call_history_all(&g_call, from, all, sizeof all / sizeof all[0], &n);
				if (rc != FZN_RPC_OK) return call_failed(rc);
				if (!n && !from) printf("no calls\n");
				for (size_t i = 0; i < n; i++) {
					char name[FZN_RPC_PEER_NAME_MAX + 1] = "";
					if (all[i].is_group) fzn_rpc_group_name_of(&g_call, all[i].whose, name, sizeof name);
					else fzn_rpc_user_name(&g_call, all[i].whose, name, sizeof name);
					past_said(&all[i].call, name[0] ? name : all[i].is_group ? "a group" : "someone", all[i].is_group);
				}
				if (n < sizeof all / sizeof all[0]) return 0;
				from += (uint32_t)n;
			}
		}
		fzn_rpc_call_past_t past[FZN_RPC_CALL_HISTORY_MAX];
		size_t n = 0;
		/* A CONTACT BY ITS KEY, as everywhere else, asked of the node by
		 * the name it goes by, which is all the call takes (sec 1982). */
		const char *why = NULL, *who = o->peer;
		/* A GROUP'S, by `@GROUP` (sec 1984), goes to the node as it is
		 * written: it is no contact to look up. */
		const fzn_rpc_peer_list_entry_t *e = o->peer[0] == '@' ? NULL : contact_named(&g_call, o->peer, &why);
		if (!e && why && strcmp(why, "no such contact") == 0) {
			say("no such contact: %s (peer-list lists them)\n", o->peer);
			return 1;
		}
		if (!e && why && strncmp(why, "two", 3) == 0) {
			say("%s\n", why);
			return 1;
		}
		if (e) who = e->name;
		const int rc = fzn_rpc_call_history(&g_call, who, strlen(who), past, FZN_RPC_CALL_HISTORY_MAX, &n);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (!n) printf("no calls with %s\n", o->peer);
		for (size_t i = 0; i < n; i++) past_said(&past[i], o->peer + (o->peer[0] == '@'), o->peer[0] == '@');
		return 0;
	}
	if (strcmp(cmd, "call-list") == 0) {
		static fzn_rpc_entry_t v[FZN_RPC_CALLS_MAX];
		size_t n = 0;
		const int rc = fzn_rpc_calls(&g_call, v, FZN_RPC_CALLS_MAX, &n);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (!n) printf("no calls\n");
		for (size_t i = 0; i < n; i++) {
			/* The other end by its contact name, where the node says
			 * whose it is and it is a contact (sec 1040). */
			char name[FZN_RPC_PEER_NAME_MAX + 1] = "", group[FZN_RPC_PEER_NAME_MAX + 1] = "";
			if (v[i].has_user) fzn_rpc_user_name(&g_call, v[i].user, name, sizeof name);
			/* AND THE GROUP whose call it is, sec 1984. */
			if (v[i].has_group) fzn_rpc_group_name_of(&g_call, v[i].group, group, sizeof group);
			/* AND WHO ELSE IS RUNG, sec 2054. */
			char others[FZN_RPC_OTHERS_MAX * (FZN_RPC_PEER_NAME_MAX + 2) + 48] = "";
			if (fzn_rpc_call_others_words(&g_call, &v[i], NULL, others, sizeof others) <= 0) others[0] = '\0';
			/* AND A RING NOT YET GOT THERE, sec 1997. */
			printf("%s  %-11s  %s%s%s%s%s%s%s%s\n", v[i].id,
			       v[i].state == FZN_RPC_RINGING_IN    ? "ringing-in"
			       : v[i].state == FZN_RPC_RINGING_OUT ? "ringing-out"
			                                            : "up",
			       v[i].kinds == (FZN_RPC_AUDIO | FZN_RPC_VIDEO) ? "audio and video"
			       : v[i].kinds == FZN_RPC_VIDEO                  ? "video"
			                                                       : "audio",
			       name[0] ? "  with " : "", name, group[0] ? "  in " : "", group,
			       others[0] ? "  also rung: " : "", others, v[i].reached ? "" : "  not reached yet");
		}
		return 0;
	}
	if (strcmp(cmd, "call") == 0) {
		if (!o->to) {
			say("call requires --to NAME[,NAME...]\n");
			return 2;
		}
		uint8_t kinds = FZN_RPC_AUDIO;
		if (o->kind) {
			if (strcmp(o->kind, "audio") == 0) kinds = FZN_RPC_AUDIO;
			else if (strcmp(o->kind, "video") == 0) kinds = FZN_RPC_VIDEO;
			else if (strcmp(o->kind, "both") == 0) kinds = FZN_RPC_AUDIO | FZN_RPC_VIDEO;
			else {
				say("--kind is audio, video or both\n");
				return 2;
			}
		}
		char id[FZN_RPC_ID_HEX + 1];
		const int rc = fzn_rpc_ring(&g_call, o->to, strlen(o->to), kinds, id);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("id: %s\n", id);
		return 0;
	}
	const char *what = strcmp(cmd, "call-answer") == 0    ? "answer"
	                   : strcmp(cmd, "call-decline") == 0 ? "decline"
	                                                      : "hangup";
	if (!o->id || strlen(o->id) != FZN_RPC_ID_HEX) {
		say("%s requires --id ID (16 hex, as call and call-list print it)\n", cmd);
		return 2;
	}
	const int rc = fzn_rpc_respond(&g_call, o->id, what);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("%s\n", strcmp(what, "answer") == 0    ? "answered"
	               : strcmp(what, "decline") == 0 ? "declined"
	                                              : "hung up");
	return 0;
}

static int do_blob_share(const cli_opts_t *o, int share) {
	uint8_t root[FZN_RPC_BLOB_HASH_LEN];
	const char *cmd = share ? "blob-share" : "blob-unshare";
	if (!o->root || hex_decode(o->root, root, sizeof(root)) != 0) {
		say("%s requires --root HEX (64 hex chars)\n", cmd);
		return 2;
	}
	if (!!o->to + !!o->to_group + !!o->public_tier != 1) {
		say("%s takes one of --to NAME, --to-group NAME or --public\n", cmd);
		return 2;
	}
	char to[2 + CLI_WHO_MAX + 1];
	if (o->to_group) snprintf(to, sizeof to, "@%s", o->to_group);
	else if (o->to) snprintf(to, sizeof to, "%s", o->to);
	const int rc = fzn_rpc_file_share(&g_call, root, o->public_tier ? NULL : to, share);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(share ? "shared\n" : "no longer shared\n");
	return 0;
}

/* ---- what takes space, sec 2301 ---- */

static const char *room_words(uint64_t n, char out[24]) {
	if (n < 1024ull * 1024 * 1024) return size_words(n, out, 24);
	snprintf(out, 24, "%.1f GiB", (double)n / (1024.0 * 1024.0 * 1024.0));
	return out;
}

/* COUNTED IN STEPS by the node, and waited for here, which a person may stop. */
#define SPACE_WAIT_MS 100
static void space_wait(void) {
	const struct timespec t = { 0, SPACE_WAIT_MS * 1000000L };
	(void)nanosleep(&t, NULL);
}

static int space_counted(int anew, fzn_rpc_space_t *v) {
	int rc;
	while ((rc = fzn_rpc_space(&g_call, anew, v)) == FZN_RPC_OK && !v->counted) space_wait();
	return rc;
}

/* THE CONVERSATION MEANT by --to or --to-group among those with files here: 1, or 0 with why not
 * said and `*rc` what to exit with. */
static int space_talk(const char *cmd, const cli_opts_t *o, const fzn_rpc_space_t *v, uint8_t key[32], int *rc) {
	const char *who = o->to_group ? o->to_group : o->to;
	size_t found = 0;
	cli_safe_t n;
	*rc = 1;
	if (strlen(who) == 64 && hex_decode(who, key, 32) == 0) return 1;
	for (size_t i = 0; i < v->count; i++)
		if (v->talks[i].group == (o->to_group != NULL) && strcmp(v->talks[i].name, who) == 0 && !found++)
			memcpy(key, v->talks[i].key, 32);
	if (found == 1) return 1;
	if (!found) {
		say("%s: nothing sent with %s is kept here (space lists who there is)\n", cmd, cli_safe(who, &n));
		return 0;
	}
	say("%s: more than one of them is called %s: give the key, which space --ids prints\n", cmd, cli_safe(who, &n));
	return 0;
}

static int space_files(const cli_opts_t *o, const fzn_rpc_space_t *v) {
	fzn_rpc_space_files_t f = { 0, 0, 0, 0, 0, NULL, 0, 0 };
	uint8_t key[32];
	uint64_t sum = 0;
	size_t only = 0;
	char size[24];
	int rc;
	if (!space_talk("space", o, v, key, &rc)) return rc;
	for (;;) {
		if ((rc = fzn_rpc_space_files(&g_call, key, &f)) != FZN_RPC_OK) {
			fzn_rpc_space_files_release(&f);
			return call_failed(rc);
		}
		if (!f.counted) space_wait();
		else if (!f.more) break;
	}
	for (size_t i = 0; i < f.count; i++) {
		const fzn_rpc_space_file_t *e = &f.files[i];
		cli_safe_t n, w;
		printf("%10s  %-32s  ", size_words(e->bytes, size, sizeof size), e->name[0] ? cli_safe(e->name, &n) : "(unnamed)");
		print_timestamp(e->sent_ms / 1000u);
		printf("  %s", e->outgoing ? "you" : e->sender[0] ? cli_safe(e->sender, &w) : "-");
		/* WHAT LETTING GO OF IT WOULD COST, or why it would be refused. */
		if (!e->others) printf("  only on this device");
		else if (!e->heard) printf("  on %u more, none heard from for a month", e->others);
		else printf("  on %u more", e->others);
		if (e->pinned) printf(", kept here by a rule");
		if (e->used) printf(", in a note or a sticker pack");
		if (e->kept) printf(", in a line you keep");
		if (e->library) printf(", in the library");
		if (e->talks > 1) printf(", sent in %u conversations", e->talks);
		printf("\n            ");
		print_hex(e->root, sizeof e->root);
		printf("\n");
		sum += e->bytes;
		only += !e->others;
	}
	if (!f.count) printf("no file sent there is kept here\n");
	else printf("%zu file(s), %s; %zu only on this device\n", f.count, room_words(sum, size), only);
	fzn_rpc_space_files_release(&f);
	return 0;
}

/* WHAT THIS HOST KEEPS and the room it takes, or one conversation's files, the largest first. */
static int do_space(const cli_opts_t *o) {
	static const struct {
		fzn_rpc_space_kind_t kind;
		const char *name, *counted;
	} kinds[] = {
		{ FZN_RPC_SPACE_TALKS, "files of conversations", "file(s)" }, { FZN_RPC_SPACE_LIBRARY, "library", "file(s)" },
		{ FZN_RPC_SPACE_BACKUPS, "versions kept of files", NULL },    { FZN_RPC_SPACE_STICKERS, "stickers", "pack(s)" },
		{ FZN_RPC_SPACE_MESSAGES, "messages", NULL },                 { FZN_RPC_SPACE_NOTES, "notes", NULL },
		{ FZN_RPC_SPACE_LOGS, "logs", NULL },                         { FZN_RPC_SPACE_REST, "the rest", NULL },
	};
	fzn_rpc_space_t v;
	char size[24], disk[24];
	uint64_t sum = 0;
	memset(&v, 0, sizeof v);
	int rc = space_counted(0, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (o->to || o->to_group) {
		rc = space_files(o, &v);
		fzn_rpc_space_release(&v);
		return rc;
	}
	for (size_t i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
		sum += v.bytes[kinds[i].kind];
		printf("%10s  %s", room_words(v.bytes[kinds[i].kind], size), kinds[i].name);
		if (kinds[i].counted && v.number[kinds[i].kind]) printf(", %llu %s", (unsigned long long)v.number[kinds[i].kind], kinds[i].counted);
		printf("\n");
	}
	printf("%10s  in all", room_words(sum, size));
	if (v.disk) printf("; %s of %s are free", room_words(v.room, size), room_words(v.disk, disk));
	printf("\n");
	if (v.count) printf("files by conversation:\n");
	for (size_t i = 0; i < v.count; i++) {
		cli_safe_t n;
		printf("%10s  %s%s, %llu file(s)", room_words(v.talks[i].bytes, size), v.talks[i].group ? "@" : "",
		       v.talks[i].name[0] ? cli_safe(v.talks[i].name, &n) : "(no contact)", (unsigned long long)v.talks[i].files);
		if (o->ids || !v.talks[i].name[0]) {
			printf("  ");
			print_hex(v.talks[i].key, 32);
		}
		printf("\n");
	}
	fzn_rpc_space_release(&v);
	return 0;
}

static int do_space_free(const cli_opts_t *o) {
	static const char *const why[] = {
		"let go of", "only this device has it: let go of here, it is gone. Give --force to do it",
		"no other device of yours that has it was heard from within a month. Give --force to let go of it here",
		"a line you keep has it. Give --force to let go of it here", "a rule keeps it here", "a note or a saved sticker pack has it",
		"it cannot be let go of now", "it is not here", "it was not sent there"
	};
	fzn_rpc_space_t v;
	uint8_t key[32], root[32];
	uint64_t freed = 0;
	size_t left = 0;
	char size[24];
	int rc;
	if ((!o->to && !o->to_group) || !o->import_count) {
		say("space-free requires --to NAME or --to-group NAME, and --root HEX (64 hex chars) for each file\n");
		return 2;
	}
	/* EVERY ONE READ before any goes. */
	for (int i = 0; i < (int)o->import_count; i++)
		if (hex_decode(o->import_paths[i], root, sizeof root) != 0) {
			cli_safe_t n;
			say("space-free: %s is not a file's root of 64 hex chars, which space --to prints\n", cli_safe(o->import_paths[i], &n));
			return 2;
		}
	memset(&v, 0, sizeof v);
	if ((rc = space_counted(0, &v)) != FZN_RPC_OK) return call_failed(rc);
	const int known = space_talk("space-free", o, &v, key, &rc);
	fzn_rpc_space_release(&v);
	if (!known) return rc;
	for (int i = 0; i < (int)o->import_count; i++) {
		fzn_rpc_space_went_t w;
		cli_safe_t n;
		(void)hex_decode(o->import_paths[i], root, sizeof root);
		while ((rc = fzn_rpc_space_free(&g_call, key, root, o->force, &w)) == FZN_RPC_OK && !w.counted) space_wait();
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("%.16s  %s", o->import_paths[i], (size_t)w.came < sizeof why / sizeof why[0] ? why[w.came] : "it was not let go of");
		if (w.came == FZN_RPC_SPACE_GONE) {
			printf(", %s", size_words(w.bytes, size, sizeof size));
			freed += w.bytes;
		} else {
			left++;
			if (w.words[0]) printf(": %s", cli_safe(w.words, &n));
		}
		printf("\n");
	}
	printf("%s freed on this device%s\n", room_words(freed, size), left ? "; the rest are here still" : "");
	return left ? 1 : 0;
}

static int do_blob_remove(const cli_opts_t *o) {
	uint8_t root[FZN_RPC_BLOB_HASH_LEN];
	if (!o->root || hex_decode(o->root, root, sizeof(root)) != 0) {
		say("blob-remove requires --root HEX (64 hex chars)\n");
		return 2;
	}
	/* WHO ELSE HAS IT, sec 2205: the last copy went as any other, and nothing said so. Asked
	 * before it goes; one not in the catalogue, or a node that keeps none, is removed as before. */
	fzn_rpc_library_else_t other;
	char span[32];
	cli_safe_t sn;
	const int known = fzn_rpc_library_else(&g_call, root, &other) == FZN_RPC_OK && (other.others || other.here);
	if (known && !other.others && !o->force) {
		say("no other device of yours has this file: removed here it is gone. Give --force to do it\n");
		return 1;
	}
	/* A COPY NOT HEARD OF FOR A MONTH is none to count on, sec 2216. */
	if (known && other.heard_s > FZN_RPC_ELSE_COUNTED_S && !o->force) {
		say("%zu other device(s) of yours have this file, and none was heard of for %s; the last was %s. Give --force to "
		    "remove it here\n", other.others, span_words((uint64_t)other.heard_s, span), cli_safe(other.name, &sn));
		return 1;
	}
	const int rc = fzn_rpc_file_remove(&g_call, root);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (known && other.others)
		printf("removed: this host's copy is gone; %zu other device(s) of yours have it\n", other.others);
	else
		printf("removed: this host's copy is gone\n");
	return 0;
}

static int do_blob_status(const cli_opts_t *o) {
	uint8_t root[FZN_RPC_BLOB_HASH_LEN];
	if (!o->root || hex_decode(o->root, root, sizeof(root)) != 0) {
		say("blob-status requires --root HEX (64 hex chars)\n");
		return 2;
	}
	static fzn_rpc_blob_status_resp_t v;
	const int rc = fzn_rpc_blob_status(&g_call, root, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!v.known) {
		printf("not held: this host has never heard of that root\n");
		return 0;
	}
	printf("leaves:   %llu of %llu\n", (unsigned long long)v.leaves_held,
	       (unsigned long long)v.leaf_count);
	printf("ranges:   %u\n", v.range_count);
	printf("complete: %s\n", v.complete ? "yes" : "no");
	/* WHY IT STANDS STILL, where the node says (sec 1998). */
	if (v.why[0]) printf("stopped:  %s\n", v.why);
	if (v.complete) printf("bytes:    %llu\n", (unsigned long long)v.byte_len);
	/*
	 * Which tier this host stored it under, read back from the key
	 * record rather than from whatever was asked for. Public means
	 * a convergent key derived from the content, so any other
	 * holder of the same bytes arrives at the same root without
	 * ever having spoken; private means a random one, so they do
	 * not.
	 *
	 * "unknown" is printed rather than guessed: a blob pulled from
	 * a peer arrived as a reference and this host wrote no key
	 * record for it, so there is no tier here to report.
	 */
	printf("tier:     %s\n",
	       v.tier == FZN_RPC_BLOB_TIER_PRIVATE
	           ? "private (random key -- not discoverable by content)"
	           : v.tier == FZN_RPC_BLOB_TIER_PUBLIC
	                 ? "public (convergent key -- dedups across users)"
	                 : "unknown (this host holds no key record for it)");
	/* WHOM IT IS SHARED WITH (sec 1016), each with the key
	 * blob-unshare --to takes for one no longer a contact or group. */
	static fzn_rpc_file_share_t *shares;
	static size_t shares_room;
	size_t shares_count = 0;
	if (fzn_rpc_file_shares(&g_call, root, &shares, &shares_room, &shares_count) == FZN_RPC_OK) {
		for (size_t i = 0; i < shares_count; i++) {
			const fzn_rpc_file_share_t *sh = &shares[i];
			if (sh->kind == FZN_RPC_FILE_SHARE_EVERYONE) {
				printf("shared:   with every contact\n");
				continue;
			}
			printf("shared:   with %s %s  key=", sh->kind == FZN_RPC_FILE_SHARE_GROUP ? "group" : "contact",
			       sh->name[0] ? sh->name : "(no longer known here)");
			print_hex(sh->key, 32);
			printf("\n");
		}
	}
	return 0;
}

static int do_blob_export(const cli_opts_t *o) {
	uint8_t root[FZN_RPC_BLOB_HASH_LEN];
	if (!o->root || hex_decode(o->root, root, sizeof(root)) != 0) {
		say("blob-export requires --root HEX (64 hex chars)\n");
		return 2;
	}
	if (!o->out) {
		say("blob-export requires --out PATH\n");
		return 2;
	}
	/* The key is optional: a blob this host added has its own on disk.
	 * One pulled from a peer arrived as a reference, and the key came
	 * with it. */
	uint8_t key[32];
	if (o->key && hex_decode(o->key, key, sizeof(key)) != 0) {
		say("--key must be 64 hex chars\n");
		return 2;
	}
	if (!length_in(o->out, 1, FZN_RPC_BLOB_PATH_MAX)) {
		say("path is empty or too long\n");
		return 1;
	}
	static fzn_rpc_blob_export_resp_t v;
	const int rc = fzn_rpc_blob_export(&g_call, root, o->key ? key : NULL, o->out, strlen(o->out), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("wrote %llu bytes\n", (unsigned long long)v.byte_len);
	return 0;
}

static int do_blob_scrub(const cli_opts_t *o) {
	uint8_t root[FZN_RPC_BLOB_HASH_LEN];
	if (!o->root || hex_decode(o->root, root, sizeof(root)) != 0) {
		say("blob-scrub requires --root HEX (64 hex chars)\n");
		return 2;
	}
	/*
	 * The loop lives here rather than in the node: each request is bounded
	 * so the node stays responsive to everyone else, and a long scrub
	 * becomes many short requests. Progress is printed as it goes, since on
	 * a large blob this is the only sign it is working.
	 */
	uint64_t at = 0, checked = 0, dropped = 0, leaf_count = 0;
	for (;;) {
		static fzn_rpc_blob_scrub_resp_t v;
		const int rc = fzn_rpc_blob_scrub(&g_call, root, at, &v);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		checked += v.checked;
		dropped += v.dropped;
		leaf_count = v.leaf_count;
		if (v.done) break;
		if (v.next_index <= at) {
			say("scrub made no progress, stopping\n");
			return 1;
		}
		at = v.next_index;
		printf("scrubbed %llu of %llu leaves...\n", (unsigned long long)at,
		       (unsigned long long)leaf_count);
	}
	printf("checked %llu of %llu leaves, dropped %llu\n", (unsigned long long)checked,
	       (unsigned long long)leaf_count, (unsigned long long)dropped);
	if (dropped > 0) {
		printf("those ranges are back on the want-list -- blob-fetch will repair them\n");
	}
	return dropped > 0 ? 1 : 0;
}

static int do_blob_fetch(const cli_opts_t *o) {
	uint8_t root[FZN_RPC_BLOB_HASH_LEN];
	if (!o->root || hex_decode(o->root, root, sizeof(root)) != 0) {
		say("blob-fetch requires --root HEX (64 hex chars)\n");
		return 2;
	}
	static fzn_rpc_blob_fetch_resp_t v;
	const int rc = fzn_rpc_blob_fetch(&g_call, root, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* Started, not finished: a blob is many round trips and this socket is
	 * not holding a connection open for them. */
	printf("transfer %u started -- watch it with blob-status\n", v.transfer_id);
	return 0;
}

static int do_config_status(const cli_opts_t *o) {
	if (!o->key) {
		say("config-status requires --key KEY\n");
		return 2;
	}
	const char *inst = o->instance ? o->instance : "";
	if (!length_in(o->key, 1, FZN_RPC_CONFIG_KEY_MAX) || strlen(inst) > FZN_RPC_PEER_NAME_MAX) {
		say("invalid key or instance\n");
		return 1;
	}
	static fzn_rpc_config_status_resp_t v;
	const int rc = fzn_rpc_config_status(&g_call, o->key, strlen(o->key), inst, strlen(inst), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (v.local_seq == 0) {
		printf("not set on this host\n");
	} else {
		printf("sequence in force here: %llu\n", (unsigned long long)v.local_seq);
	}
	for (size_t i = 0; i < v.count; i++) {
		if (v.rows[i].acked == 0) {
			printf("  %-20s not confirmed\n", v.rows[i].name);
		} else if (v.rows[i].acked < v.local_seq) {
			printf("  %-20s behind (applied sequence %llu)\n", v.rows[i].name,
			       (unsigned long long)v.rows[i].acked);
		} else {
			printf("  %-20s applied\n", v.rows[i].name);
		}
	}
	if (v.count == 0) printf("  (no siblings to apply it)\n");
	return 0;
}

/* WHERE A SETTING MAY STAND, and where a value stands, in words: the node's
 * schema says FZN_SCHEMA_ESTATE and _HOST (sec 1099). */
static const char *scope_words(unsigned scopes) {
	if ((scopes & FZN_SCHEMA_ESTATE) && (scopes & FZN_SCHEMA_HOST)) return "estate,host";
	if (scopes & FZN_SCHEMA_ESTATE) return "estate";
	if (scopes & FZN_SCHEMA_HOST) return "host";
	return "-";
}

static const char *set_at_words(unsigned set_at) {
	return set_at == FZN_SCHEMA_HOST ? "this host" : set_at == FZN_SCHEMA_ESTATE ? "every host" : "default";
}

/*
 * A SETTING NAMED WITH SLASHES, as messages and older help write them
 * (net/address, message/unsend), taken as its dots (sec 1982): asked as
 * typed first, and only where the node says it is no setting's key, again
 * with each slash a dot. `*key` is then the dotted one.
 */
static int key_refused(int rc) { return rc != FZN_RPC_OK && strstr(g_call.error, "not a setting") != NULL; }

static const char *key_dotted(const char *typed) {
	static char dotted[FZN_RPC_CONFIG_KEY_MAX + 1];
	snprintf(dotted, sizeof dotted, "%s", typed);
	for (char *p = dotted; *p; p++)
		if (*p == '/') *p = '.';
	return dotted;
}

/* AN ADDRESS AS EVERY --address TAKES IT, HOST:PORT, written as the setting
 * keeps it, HOST PORT; anything else as typed. */
static const char *address_spaced(const char *value) {
	static char spaced[FZN_RPC_CONFIG_VALUE_MAX + 1];
	const char *colon = strrchr(value, ':');
	if (!colon || strchr(value, ' ') || colon == value || strchr(value, ':') != colon || !colon[1]
	    || strspn(colon + 1, "0123456789") != strlen(colon + 1) || strlen(value) >= sizeof spaced)
		return value;
	snprintf(spaced, sizeof spaced, "%.*s %s", (int)(colon - value), value, colon + 1);
	return spaced;
}

static int do_config_schema(const cli_opts_t *o) {
	const char *prefix = o->key ? o->key : "";
	if (strlen(prefix) > FZN_RPC_CONFIG_KEY_MAX) {
		say("failed to build request\n");
		return 1;
	}
	static fzn_rpc_config_schema_resp_t v;
	int rc = fzn_rpc_config_schema(&g_call, prefix, strlen(prefix), &v);
	if ((rc != FZN_RPC_OK || !v.count) && strchr(prefix, '/')) {
		prefix = key_dotted(prefix);
		rc = fzn_rpc_config_schema(&g_call, prefix, strlen(prefix), &v);
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* NOTHING MATCHED is said, and fails, where an empty answer read as done
	 * (sec 1982). */
	if (!v.count) {
		say("no setting's key begins with %s: config-schema with no --key lists them all\n", prefix);
		return 1;
	}
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_config_schema_entry_t *e = &v.entries[i];
		printf("%s\n", e->key);
		printf("    %s\n", e->summary);
		printf("    type=%s", fzn_schema_type_name(e->type));
		if (e->type == FZN_SCHEMA_COUNT || e->type == FZN_SCHEMA_DURATION) {
			printf(" range=%lld..%lld", (long long)e->min, (long long)e->max);
			if (e->unit_len) printf(" unit=%s", e->unit);
		}
		printf(" default=%s\n", e->default_value);
		printf("    scope=%s", scope_words(e->scopes));
		if (e->flags & FZN_SCHEMA_RESTART) printf(" restart-required");
		if (e->flags & FZN_SCHEMA_SENSITIVE) printf(" sensitive");
		if (e->flags & FZN_SCHEMA_ADVANCED) printf(" advanced");
		if (e->flags & FZN_SCHEMA_ADVERTISED) printf(" advertised");
		if (e->flags & FZN_SCHEMA_VERB) printf(" set-by-its-own-verb");
		if (e->flags & FZN_SCHEMA_SAFE_LOWER) printf(" safer-lower");
		if (e->flags & FZN_SCHEMA_SAFE_HIGHER) printf(" safer-higher");
		printf("\n");
	}
	if (v.truncated) {
		printf("(more settings match -- narrow with --key PREFIX)\n");
	}
	return 0;
}

static int do_config_get(const cli_opts_t *o) {
	if (!o->key) {
		say("config-get requires --key KEY\n");
		return 2;
	}
	if (!length_in(o->key, 1, FZN_RPC_CONFIG_KEY_MAX)) {
		say("failed to build request\n");
		return 1;
	}
	static fzn_rpc_config_get_resp_t v;
	int rc = fzn_rpc_config_get(&g_call, o->key, strlen(o->key), &v);
	if (key_refused(rc) && strchr(o->key, '/')) rc = fzn_rpc_config_get(&g_call, key_dotted(o->key), strlen(o->key), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* Provenance beside the value: without it a user cannot tell
	 * an edit that took effect from one that was ignored. */
	if (v.redacted) {
		/* Say plainly that the value is withheld rather than printing
		 * the empty string it arrived as -- an empty line would read
		 * as "this setting has no value", which is a different and
		 * usually wrong thing. */
		printf("%s  [%s]\n", v.configured ? "(set, write-only)" : "(not set)", set_at_words(v.set_at));
	} else {
		printf("%s  [%s]\n", v.value, set_at_words(v.set_at));
	}
	return 0;
}

/*
 * Whether a change to `key` waits for a restart: its declaration's
 * FZN_SCHEMA_RESTART. No reply to `set` says it since sec 1565, so
 * the reply's flag read here before left "restart required" unprintable.
 */
static int waits_for_restart(const char *key) {
	static fzn_rpc_config_schema_resp_t one;
	if (fzn_rpc_config_schema(&g_call, key, strlen(key), &one) != FZN_RPC_OK) return 0;
	for (size_t i = 0; i < one.count; i++)
		if (one.entries[i].key_len == strlen(key) && memcmp(one.entries[i].key, key, one.entries[i].key_len) == 0)
			return (one.entries[i].flags & FZN_SCHEMA_RESTART) != 0;
	return 0;
}

static int do_config_set(const cli_opts_t *o) {
	if (!o->key || !o->value) {
		say("config-set requires --key KEY --value VALUE\n");
		return 2;
	}
	const char *expect = o->if_current ? o->if_current : "";
	if (!length_in(o->key, 1, FZN_RPC_CONFIG_KEY_MAX) || strlen(o->value) > FZN_RPC_CONFIG_VALUE_MAX ||
	    strlen(expect) > FZN_RPC_CONFIG_VALUE_MAX) {
		say("failed to build request\n");
		return 1;
	}
	const char *key = o->key;
	const char *value = !strcmp(key_dotted(key), "net.address") ? address_spaced(o->value) : o->value;
	int rc = fzn_rpc_config_set(&g_call, key, strlen(key), value, strlen(value), *expect ? expect : NULL,
	                            strlen(expect), NULL);
	if (key_refused(rc) && strchr(key, '/')) {
		key = key_dotted(key);
		rc = fzn_rpc_config_set(&g_call, key, strlen(key), value, strlen(value), *expect ? expect : NULL,
		                        strlen(expect), NULL);
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* Held: taken, written within about a second (sec 1037). */
	const int held = g_call.held;
	printf(held ? "ok held (written within a second)\n" : waits_for_restart(key) ? "ok (restart required)\n" : "ok\n");
	return 0;
}

/*
 * BACK TO THE DEFAULT (sec 1103): the value set here cleared, so the
 * setting follows the default, or a value set for every host, again -- the
 * window's "Default (X)". The choice not to have one, kept apart from a value
 * that happens to equal the default, which config-set cannot express. For a
 * key the host's profile names the default is the product's value, in force
 * at once and moved by a revision (sec 2117); config-get then says it as
 * `VALUE  [default]`.
 */
static int do_config_clear(const cli_opts_t *o) {
	if (!o->key) {
		say("config-clear requires --key KEY\n");
		return 2;
	}
	if (!length_in(o->key, 1, FZN_RPC_CONFIG_KEY_MAX)) {
		say("failed to build request\n");
		return 1;
	}
	const char *key = o->key;
	int rc = fzn_rpc_config_clear(&g_call, key, strlen(key));
	if (key_refused(rc) && strchr(key, '/')) {
		key = key_dotted(key);
		rc = fzn_rpc_config_clear(&g_call, key, strlen(key));
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	const int held = g_call.held;
	printf(held ? "ok held (written within a second)\n" : waits_for_restart(key) ? "ok (restart required)\n" : "ok\n");
	return 0;
}

/* WHO TURNED IT ON, and who sees it, sec 2197: another of the same person's devices may have, and
 * whoever is at this one is told. */
struct setter_seek {
	const char *key;
	char name[64];
};

static void setter_named(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	struct setter_seek *s = ctx;
	char hex[65];
	fzn_hex_encode(e->host_pubkey, 32, hex);
	if (strcmp(hex, s->key) == 0 && e->name_len)
		snprintf(s->name, sizeof s->name, "%.*s", (int)e->name_len, (const char *)e->name);
}

static void location_turned_on_by(void) {
	fzn_rpc_setting_by_t by;
	char when[24];
	/* A node from before this cannot say, and says so. */
	if (fzn_rpc_setting_by(&g_call, "location.enabled", &by) != FZN_RPC_OK) {
		printf("turned on:  by whom could not be read: %s\n", g_call.error);
		return;
	}
	if (!by.at) {
		printf("turned on:  by no one, it is this program's default\n");
		return;
	}
	struct setter_seek s = { by.setter, "" };
	if (!by.own) (void)fzn_rpc_siblings_each(&g_call, setter_named, &s);
	cli_safe_t name;
	printf("turned on:  %s, by %s\n", utc_words(by.when, when),
	       by.own ? "this machine" : s.name[0] ? cli_safe(s.name, &name) : by.setter);
}

static void location_shared_with(void) {
	static fzn_rpc_peer_list_resp_t v;
	size_t n = 0;
	cli_safe_t name;
	if (peer_list_active(&g_call, &v) != FZN_RPC_OK || fzn_rpc_peer_shares(&g_call, &v) != FZN_RPC_OK) {
		printf("shared:     with whom could not be read: %s\n", g_call.error);
		return;
	}
	printf("shared:     your other machines can ask for it");
	for (size_t i = 0; i < v.count; i++)
		if (v.entries[i].share_location) {
			const uint8_t p = v.entries[i].share_precision;
			n++;
			printf("; %s %s", cli_safe(v.entries[i].name, &name),
			       p == FZN_RPC_LOCATION_PRECISION_COARSE   ? "to about 1 km"
			       : p == FZN_RPC_LOCATION_PRECISION_REGION ? "to about 10 km"
			                                                 : "exactly");
		}
	printf("%s\n", n ? "" : ", and nobody else");
	printf("to stop:    config-set --key location.enabled --value off\n");
}

static int do_location_status(void) {
	static fzn_rpc_location_status_resp_t st;
	const int rc = fzn_rpc_location_status(&g_call, &st);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/*
	 * BOTH ANSWERS, always, and never one standing in for the
	 * other. "configured" is what was asked for and "sampling" is
	 * what is happening; printing only the second would hide that
	 * anything was ever asked, and printing only the first is the
	 * defect this verb exists to make visible.
	 */
	printf("configured: %s\n", st.configured ? "on" : "off");
	printf("sampling:   %s\n", st.sampling ? "yes" : "no");
	/* Named whether or not it is answering: a wrong port and a
	 * stopped gpsd are different problems and read the same
	 * without it. */
	if (st.source_len > 0) {
		printf("source:     %s every %us\n", st.source, (unsigned)st.interval_s);
	}
	if (!st.sampling && st.configured) {
		/* The case worth a sentence rather than a flag: somebody
		 * asked for a track and is not getting one. */
		const char *why = "for an unrecorded reason";
		if (st.stopped_reason == FZN_RPC_LOCATION_STOPPED_UNREACHABLE) {
			why = "the source is not answering -- is gpsd running, at that host "
			       "and port?";
		} else if (st.stopped_reason == FZN_RPC_LOCATION_STOPPED_SOURCE) {
			why = "the source could not be set up at all";
		} else if (st.stopped_reason == FZN_RPC_LOCATION_STOPPED_TIMER) {
			why = "no sampling timer could be registered";
		}
		printf("NOT sampling though it was asked to: %s\n", why);
	}
	if (st.configured) {
		location_turned_on_by();
		location_shared_with();
	}
	return 0;
}

static int do_location_show(const cli_opts_t *o) {
	/* --origin defaults to this host's own track. */
	const char *origin = o->origin ? o->origin : "";
	if (strlen(origin) > CLI_WHO_MAX) {
		say("failed to build request\n");
		return 1;
	}
	static fzn_rpc_location_show_resp_t v;
	const int rc = fzn_rpc_location_show(&g_call, origin, strlen(origin), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/*
	 * The last answer from that peer (fuzzypickles sec 101), before the fixes: a
	 * friend who shares and has nothing answers with none, which is
	 * a different fact from never having answered.
	 */
	if (v.answered) {
		const uint64_t now = (uint64_t)time(NULL);
		printf("last answer: %llus ago, %u fix%s\n",
		       (unsigned long long)(now > v.answered_at ? now - v.answered_at : 0),
		       (unsigned)v.answered_fixes, v.answered_fixes == 1 ? "" : "es");
	}
	if (v.count == 0) {
		printf("(no location fixes)\n");
		return 0;
	}
	printf("high water: %llu\n", (unsigned long long)v.high_water_seq);
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_location_show_entry_t *e = &v.entries[i];
		/* Coordinates as plain decimal degrees: this is the one place
		 * a human reads them, and 1e-7 units would be unreadable. */
		printf("%llu  %+.7f %+.7f", (unsigned long long)e->seq, e->lat_e7 / 1e7,
		       e->lon_e7 / 1e7);
		/* Accuracy prints as an ellipse when the axes differ, which is
		 * the honest shape -- see geolocation.md. */
		/* 0 metres means the receiver reported no estimate -- say so
		 * rather than printing a fabricated radius as a measurement. */
		if (e->acc_e_m == 0 || e->acc_n_m == 0) {
			printf("  +/-?");
		} else if (e->acc_e_m == e->acc_n_m) {
			printf("  +/-%um", e->acc_e_m);
		} else {
			printf("  +/-%um E %um N", e->acc_e_m, e->acc_n_m);
		}
		if (e->has_alt) {
			printf("  alt %dm", e->alt_m);
			if (e->acc_v_m) {
				printf(" +/-%um", e->acc_v_m);
			} else {
				printf(" +/-?");
			}
		}
		if (e->has_bearing) printf("  brg %u", e->bearing_deg);
		if (e->is_coarse) printf("  [coarse]");
		printf("  ");
		print_timestamp(e->utc_s);
		printf("\n");
	}
	return 0;
}

static int do_location_share(const cli_opts_t *o) {
	if (!o->name) {
		say("location-share requires --name PEER\n");
		return 2;
	}
	if (!o->share_given) {
		say("location-share requires --enable or --disable\n");
		return 2;
	}
	if (!length_in(o->name, 1, CLI_WHO_MAX)) {
		say("failed to build request\n");
		return 1;
	}
	int reaches = 0;
	const int rc = fzn_rpc_location_share(&g_call, o->name, strlen(o->name), o->share_enable,
	                                       o->precision, &reaches);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* A share is the user's (fuzzypickles sec 103) and travels in the signed peer record;
	 * a host that cannot sign one changed only itself, and "ok" alone would
	 * claim otherwise. */
	if (reaches)
		printf("ok\n");
	else
		printf("ok, on this host only -- it holds no peer-manage capability, so "
		       "your other hosts keep what they had\n");
	return 0;
}

static int do_location_fetch(const cli_opts_t *o) {
	if (!o->name) {
		say("location-fetch requires --name NAME\n");
		return 2;
	}
	/* No --origin: a peer answers only about itself, so asking one about a
	 * third party is a request that cannot be honoured rather than one that
	 * is merely refused. */
	if (!length_in(o->name, 1, CLI_WHO_MAX)) {
		say("invalid name\n");
		return 1;
	}
	const int rc = fzn_rpc_location_fetch(&g_call, o->name, strlen(o->name));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* The query went out, which is not an answer coming back: location-show
	 * is where the answer appears, if the far side chose to give one. */
	printf("ok\n");
	return 0;
}

/* A pin dropped by hand, recorded as this host's own fix, now. The Android
 * app hands the platform's fixes over the same request. */
static int do_location_record(const cli_opts_t *o) {
	fzn_location_fix_t fix;
	memset(&fix, 0, sizeof(fix));
	fix.acc_e = fix.acc_n = FZN_LOCATION_ACC_UNKNOWN;
	if (parse_degrees_e7(o->lat, 900000000, &fix.lat_e7) != 0 ||
	    parse_degrees_e7(o->lon, 1800000000, &fix.lon_e7) != 0) {
		say("location-record requires --lat DEGREES --lon DEGREES, "
		                "at most seven places\n");
		return 2;
	}
	if (o->accuracy) {
		unsigned long long acc = 0;
		if (parse_count(o->accuracy, UINT32_MAX, &acc) != 0) {
			say("--accuracy is whole metres\n");
			return 2;
		}
		fix.acc_e = fix.acc_n = fzn_location_acc_encode((uint32_t)acc);
	}
	if (o->altitude) {
		char *end = NULL;
		errno = 0;
		long alt = strtol(o->altitude, &end, 10);
		if (errno != 0 || !end || *end != '\0' || end == o->altitude || alt < INT16_MIN ||
		    alt > INT16_MAX) {
			say("--altitude is whole metres\n");
			return 2;
		}
		fix.alt_m = (int16_t)alt;
		fix.has_alt = 1;
		fix.acc_v = FZN_LOCATION_ACC_UNKNOWN;
	}
	fix.utc_s = (uint32_t)time(NULL);
	int recorded = 0;
	const int rc = fzn_rpc_location_record(&g_call, &fix, &recorded);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* Said, not left to `ok`: a discarded fix answered with a bare ok reads
	 * as a recorded one. */
	printf(recorded ? "recorded\n"
	                : "discarded: less accurate than this host keeps "
	                  "(location.accuracy)\n");
	return 0;
}

static int do_identity_backup(const cli_opts_t *o) {
	if (!o->out) {
		say("identity-backup needs --out DIR\n");
		return 2;
	}
	if (!length_in(o->out, 1, FZN_RPC_BLOB_PATH_MAX)) {
		say("failed to build request\n");
		return 1;
	}
	static fzn_rpc_identity_backup_resp_t v;
	const int rc = fzn_rpc_identity_backup(&g_call, o->out, strlen(o->out), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* The figures are the evidence a backup happened -- "ok" alone
	 * cannot be told from a backup of nothing. */
	printf("copied %llu file(s), %llu bytes\n", (unsigned long long)v.files,
	          (unsigned long long)v.bytes);
	printf("these files include secret keys -- encrypt whatever you copy them onto\n");
	return 0;
}

static int secret_read(const char *ask, char *out, size_t cap);

/* WHAT A RESTORE IS NOT FOR, sec 2035, said before one runs: the device the backup is of,
 * lost or stolen and still running, would run as this one -- one device to everybody, a
 * friend's line going to whichever answers. */
static void say_restore_beside(void) {
	printf("a restored backup makes this device the one the backup is of. If that device may still run -- lost or "
	       "stolen, not broken or wiped -- both would run as you, and a friend's next line could go to whoever holds "
	       "it\n"
	       "then do not restore: join this device with a code from another of your devices (host-join --code FZI1:...), "
	       "and take the old one out there (host-lost, then host-gone --host IT)\n"
	       "if it was your only device, restore, and then go on as restore says, which takes the old key out once "
	       "nothing of yours is on this device alone\n");
}

/* AND AFTER ONE, the way out where the original may still run: another device joined and
 * put in charge, everything here handed to it first, then this key out and this device
 * joined again -- pressed in another order, contacts and lines went with the key. */
static void say_way_out_restored(void) {
	printf("if the device it was of may still run: make a code here (host-invite) and join another device by it, "
	       "put that one in charge (estate-root-add --key ITS_KEY), and run host-hand-over --host IT here, which waits "
	       "until it holds everything of yours that is here; only then take this key out there (host-gone), reset "
	       "this device and join it again\n");
}

#ifndef _WIN32
/* HOW FAR, on a terminal alone, from a process of its own as this one waits for the answer. */
static int backup_job_print(void *ctx, const fzn_rpc_job_t *j) {
	(void)ctx;
	if (strcmp(j->kind, "backing-up") != 0 && strcmp(j->kind, "restoring") != 0) return 1;
	if (j->total) fprintf(stderr, "\r%3u%% ", (unsigned)(j->done >= j->total ? 100u : j->done * 100u / j->total));
	fflush(stderr);
	return 0;
}

static pid_t backup_progress(void) {
	if (!isatty(STDERR_FILENO)) return 0;
	const pid_t asked = getpid(), child = fork();
	if (child != 0) return child;
	/* ENDS WITH THE ONE THAT ASKED, however that ends. */
	while (getppid() == asked) {
		sleep(1);
		(void)fzn_rpc_jobs(&g_call, NULL, backup_job_print, NULL);
	}
	_exit(0);
}

static void backup_progress_end(pid_t child) {
	if (child <= 0) return;
	(void)kill(child, SIGKILL);
	(void)waitpid(child, NULL, 0);
	fprintf(stderr, "\r     \r");
}
#endif

/* STARTED AGAIN as the host restored, looked for each second: a host of a hundred thousand
 * lines takes half a minute to its first answer, and one asked before says it is not there. */
#define RESTORED_WAIT_S 600u
static int restored_answers(const uint8_t before[32]) {
	for (unsigned s = 0; s < RESTORED_WAIT_S; s++) {
		uint8_t host[32], user[32];
		if (fzn_rpc_identity(&g_call, host, user) == FZN_RPC_OK && memcmp(host, before, 32) != 0) return 1;
		sleep(1);
	}
	return 0;
}

/* WHAT IS NOT IN IT, said with the day it was made: nothing on the device shows that anything
 * is missing. */
static void say_restored_as_of(uint64_t made) {
	const time_t at = (time_t)made;
	struct tm t;
	char when[40];
	if (!made || !localtime_r(&at, &t) || !strftime(when, sizeof when, "%Y-%m-%d %H:%M", &t)) return;
	printf("it is as it was at %s: what was written, received or changed after that is not in it. Another device of "
	       "yours gives back what it holds of that. With no other device, the lines between you and your friends since "
	       "then are not shown here, because the backup was made before them. They are not lost: your friends still "
	       "have them, and this device does not fetch them from there. Anybody you added since is not here either; "
	       "they show up as asking for contact once their devices have missed you for a while\n", when);
	/* ITS OWN DEVICES TOO, sec 2380: nobody here can tell which of them was taken out since. */
	printf("a device of yours that joined since then finds this one by itself, within a few minutes of being on. Look "
	       "through your devices after that (host-list): one that you took out since, lost or stolen, may be among them "
	       "again. Take it out again\n");
}

/* backup and restore, sec 1761's one sealed file: the passphrase from the
 * terminal, asked for twice as a file is made, or the one line of a pipe. */
static int do_backup_file(const cli_opts_t *o, int make) {
	char path[FZN_RPC_BLOB_PATH_MAX + 1u], cwd[PATH_MAX], pass[258], again[258];
	const char *named = make ? o->out : o->from;
	size_t files = 0;
	uint64_t bytes = 0;
	int rc;
	if (!named || !named[0]) {
		say(make ? "backup needs --out FILE\n" : "restore needs --from FILE\n");
		return 2;
	}
	/* SAID BEFORE IT RUNS, sec 2035: restored beside an original a thief still runs, both
	 * were one device, and a friend's next line went to the thief. */
	if (!make && !(o->value && strcmp(o->value, "yes") == 0)) {
		say_restore_beside();
		printf("nothing was restored: if the device the backup is of is gone for good, restore --from %s --value yes\n",
		       named);
		return 1;
	}
	/* THE HOST TAKES AN ABSOLUTE PATH, as notes-part has it. */
	const int n = named[0] == '/' ? snprintf(path, sizeof path, "%s", named)
	              : getcwd(cwd, sizeof cwd) ? snprintf(path, sizeof path, "%s/%s", cwd, named)
	                                        : -1;
	if (n < 0 || (size_t)n >= sizeof path) {
		say("cannot make %s absolute\n", named);
		return 1;
	}
	if (!secret_read("passphrase: ", pass, sizeof pass)) return 1;
	/* AS THE WINDOW ASKS OF IT: the file may lie anywhere, for as long as
	 * somebody cares to try. */
	if (make && strlen(pass) < 10) {
		memset(pass, 0, sizeof pass);
		say("a passphrase of at least ten characters: whoever has the file may try for ever\n");
		return 1;
	}
#ifndef _WIN32
	if (make && isatty(STDIN_FILENO)) {
		const int same = secret_read("again: ", again, sizeof again) && strcmp(pass, again) == 0;
		memset(again, 0, sizeof again);
		if (!same) {
			memset(pass, 0, sizeof pass);
			say("those two are not the same\n");
			return 1;
		}
	}
#endif
	uint8_t before[32] = { 0 }, user[32];
	uint64_t made = 0;
	if (!make) (void)fzn_rpc_identity(&g_call, before, user);
#ifndef _WIN32
	const pid_t progress = backup_progress();
#endif
	rc = make ? fzn_rpc_backup_make(&g_call, path, strlen(path), pass, strlen(pass), &files, &bytes)
	          : fzn_rpc_backup_restore_made(&g_call, path, strlen(path), pass, strlen(pass), &made);
#ifndef _WIN32
	backup_progress_end(progress);
#endif
	memset(pass, 0, sizeof pass);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (make)
		printf("%llu file(s), %llu bytes, sealed in %s\nnothing opens it without the passphrase\n",
		       (unsigned long long)files, (unsigned long long)bytes, path);
	else {
		printf("restored: this host starts again as the one the file is of\n"
		       "do not start that other one again beside it\n");
		say_restored_as_of(made);
		say_way_out_restored();
		fflush(stdout);
		if (!restored_answers(before)) {
			say("it has not answered in %u s since: its log says what it is at\n", RESTORED_WAIT_S);
			return 1;
		}
		printf("it answers again, as the device restored\n");
	}
	return 0;
}

static int do_identity_reset(const cli_opts_t *o) {
	/* Named rather than fetched: a reset that looked the identity up
	 * itself would need no confirmation at all, and this cannot be undone
	 * (fuzzypickles sec 110). */
	uint8_t named[32];
	if (!o->identity || hex_decode(o->identity, named, sizeof(named)) != 0) {
		say("identity-reset needs --identity USER_PUBKEY, the 64 hex "
		                "characters `status` shows as the user pubkey\n");
		return 2;
	}
	static fzn_rpc_identity_reset_resp_t v;
	const int rc = fzn_rpc_identity_reset(&g_call, named, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("removed %llu file(s); the daemon has stopped\n", (unsigned long long)v.files);
	printf("start it again for a new identity\n");
	return 0;
}

/* NO NAME IS BOTH (`name_clash` above): refused with the reason, as the
 * window refuses it, since a group made here shows in the window's one
 * list beside the contact it would be confused with. */
static int name_refused(const char *name, int for_group) {
	if (name_clash(&g_call, name, strlen(name), for_group) != 1) return 0;
	say("%s is already called %s; choose another name, so the two are told apart\n",
	        for_group ? "a contact" : "a group", name);
	return 1;
}

static int do_group_create(const cli_opts_t *o) {
	if (!o->group) {
		say("group-create requires --group NAME\n");
		return 2;
	}
	if (!length_in(o->group, 1, FZN_RPC_PEER_NAME_MAX)) {
		say("invalid name\n");
		return 1;
	}
	if (name_refused(o->group, 1)) return 1;
	static fzn_rpc_group_create_resp_t v;
	const int rc = fzn_rpc_group_create(&g_call, o->group, strlen(o->group), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("chat_id (hex): ");
	print_hex(v.chat_id, sizeof(v.chat_id));
	printf("\n");
	return 0;
}

/* group-add-member and group-remove-member: the act goes into the group's
 * signed log (sec 626), so it says only what happened there. */
static int do_group_member(const cli_opts_t *o, const char *cmd) {
	const int adding = strcmp(cmd, "group-add-member") == 0 || strcmp(cmd, "group-add-admin") == 0;
	const int admin = strstr(cmd, "-admin") != NULL;
	if (!o->group || !o->peer) {
		say("%s requires --group NAME --peer PEER_NAME\n", cmd);
		return 2;
	}
	if (!length_in(o->group, 1, FZN_RPC_PEER_NAME_MAX) || !length_in(o->peer, 1, CLI_WHO_MAX)) {
		say("invalid name\n");
		return 1;
	}
	size_t approvals = 0, needed = 0;
	const int rc = admin ? fzn_rpc_group_admin(&g_call, o->group, strlen(o->group), o->peer,
	                                            strlen(o->peer), adding, &approvals, &needed)
	               : adding ? fzn_rpc_group_add_member(&g_call, o->group, strlen(o->group), o->peer,
	                                                    strlen(o->peer))
	                        : fzn_rpc_group_remove_member(&g_call, o->group, strlen(o->group),
	                                                       o->peer, strlen(o->peer));
	if (rc != FZN_RPC_OK) return who_failed(rc, o->peer, o->group);
	if (needed) {
		/* A proposal: another admin approves by asking the same. */
		printf("proposed: %zu of the %zu admins needed agree; each other admin must ask the "
		       "same\n",
		       approvals, needed);
		return 0;
	}
	printf(admin ? (adding ? "admin added\n" : "admin removed\n")
	             : (adding ? "member added\n" : "member removed\n"));
	return 0;
}

/* group-hosts, group-host-out and group-host-in, sec 2052: a group's devices, and one
 * taken out of it or let back, named by its key or the first 8 or more hex of it. */
static int do_group_hosts(const cli_opts_t *o, const char *cmd) {
	const int listing = strcmp(cmd, "group-hosts") == 0;
	fzn_rpc_group_host_t *hosts = NULL;
	size_t n = 0, i, match = 0, prefix;
	if (!o->group || (!listing && !o->host)) {
		say(listing ? "%s requires --group NAME\n" : "%s requires --group NAME --host KEY\n", cmd);
		return 2;
	}
	if (!length_in(o->group, 1, FZN_RPC_PEER_NAME_MAX)) {
		say("invalid name\n");
		return 1;
	}
	prefix = o->host ? strlen(o->host) : 0;
	if (!listing) {
		for (i = 0; i < prefix && isxdigit((unsigned char)o->host[i]); i++)
			;
		if (i != prefix || prefix < 8 || prefix > 64) {
			say("%s: --host is a device's key in hex, whole or its first 8 or more digits\n", cmd);
			return 1;
		}
	}
	const int rc = fzn_rpc_group_hosts(&g_call, o->group, strlen(o->group), &hosts, &n);
	if (rc != FZN_RPC_OK) {
		free(hosts);
		return call_failed(rc);
	}
	if (listing) {
		for (i = 0; i < n; i++) {
			char hex[65];
			fzn_hex_encode(hosts[i].host, 32, hex);
			printf("%s  %-20s  epoch %lu  %s\n", hex, hosts[i].member, (unsigned long)hosts[i].keyed,
			       hosts[i].state == FZN_RPC_GROUP_HOST_IN          ? "in"
			       : hosts[i].state == FZN_RPC_GROUP_HOST_TAKEN_OUT ? "TAKEN OUT by its person: still reads the group"
			       : hosts[i].state == FZN_RPC_GROUP_HOST_UNSEALABLE
			               ? "READS NOTHING: the key it gave the group cannot be used; it has to give another"
			                                                        : "out of the group");
		}
		if (!n) printf("the group names no device\n");
		free(hosts);
		return 0;
	}
	for (i = 0; i < n; i++) {
		char hex[65];
		fzn_hex_encode(hosts[i].host, 32, hex);
		if (strncasecmp(hex, o->host, prefix) == 0) {
			if (match++) break;
			memmove(&hosts[0], &hosts[i], sizeof hosts[0]);
		}
	}
	if (match != 1) {
		say(match ? "%s: more than one device of the group begins %s: give more of its key\n"
		          : "%s: the group names no device %s (group-hosts lists them)\n",
		    cmd, o->host);
		free(hosts);
		return 1;
	}
	const int out = strcmp(cmd, "group-host-out") == 0;
	uint8_t host[32];
	memcpy(host, hosts[0].host, 32);
	free(hosts);
	const int rc2 = fzn_rpc_group_host_out(&g_call, o->group, strlen(o->group), host, out);
	if (rc2 != FZN_RPC_OK) return call_failed(rc2);
	printf(out ? "the device is taken out of the group: a new epoch is sealed to the others, and it reads nothing "
	             "said there from now on\n"
	           : "the device is let back into the group: it names itself again at its next round\n");
	return 0;
}

static int do_group_show(const cli_opts_t *o) {
	if (!o->group) {
		say("group-show requires --group NAME\n");
		return 2;
	}
	if (!length_in(o->group, 1, FZN_RPC_PEER_NAME_MAX)) {
		say("invalid name\n");
		return 1;
	}
	static fzn_rpc_group_show_resp_t v;
	const int rc = fzn_rpc_group_show(&g_call, o->group, strlen(o->group), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* An older daemon has no such word, and the roster stands without it. */
	(void)fzn_rpc_group_water(&g_call, o->group, strlen(o->group), &v);
	printf("group: %s\n", v.group_name);
	/* NO ID OF ZEROS, sec 2046: a node of before names none for a group this
	 * user was taken out of, and zeros read as an id. */
	static const uint8_t no_id[32];
	if (memcmp(v.chat_id, no_id, sizeof no_id) != 0) {
		printf("chat_id (hex): ");
		print_hex(v.chat_id, sizeof(v.chat_id));
		printf("\n");
	}
	/* TAKEN OUT, sec 2046: the roster this host holds lists everybody but
	 * this user, who is told so rather than left to see it. */
	int in = 0;
	for (size_t i = 0; i < v.member_count && !in; i++)
		in = memcmp(v.members[i].root_pubkey, v.self_root, 32) == 0;
	if (!in && v.member_count)
		printf("you: taken out of this group; what it said is kept here, and nothing more reaches you\n");
	/* A group has no key and no epoch: its admins are the roots its log
	 * names (sec 626). */
	printf("admin (you are one of its admins): %s\n", v.is_admin ? "yes" : "no");
	int earlier = 0;
	if (fzn_rpc_group_earlier_get(&g_call, o->group, strlen(o->group), &earlier) == FZN_RPC_OK)
		printf("earlier: %s\n", earlier ? "on (a member added later reads what retention holds)"
		                                 : "off (a member added later starts from joining)");
	printf("members (%zu):\n", v.member_count);
	for (size_t i = 0; i < v.member_count; i++) {
		const fzn_rpc_group_member_entry_t *m = &v.members[i];
		cli_safe_t mn;
		/* A nameless row is this user or somebody who is not a contact. */
		const char *nameless = fzn_rpc_group_nameless_label(&v, i);
		printf("  %s  root_pubkey=", m->name_len > 0 ? cli_safe(m->name, &mn) : nameless);
		print_hex(m->root_pubkey, sizeof(m->root_pubkey));
		if (m->admin) printf("  (admin)");
		/* What this host has written and they have said they hold: a floor,
		 * and nothing for this user's own row. */
		if (v.own_high_seq > 0 && m->name_len > 0) {
			/* NO FIGURE, sec 1772: these are places in this host's stream,
			 * where a reaction, a line sealed again for a newcomer and one
			 * trimmed since each have one, and read as messages written. */
			printf(!m->heard                           ? "  no word yet on your messages"
			       : m->acked_seq >= v.own_high_seq ? "  has all your messages"
			                                          : "  has not all your messages yet");
		}
		printf("\n");
	}
	return 0;
}


/* ---- hostup and alarms, fuzznet secs 1815, 1817 and 1818 ---------------- */

/* A HOST AS A PERSON NAMED IT: a sibling's name, which may hold spaces the
 * node's verbs cannot carry, to its key's first sixteen hex digits; anything
 * else as given (`self`, hex). */
struct named_sibling {
	const char *named;
	char *hex;
	int found;
};

static void sibling_named(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	struct named_sibling *s = ctx;
	if (s->found || e->name_len != strlen(s->named) || memcmp(e->name, s->named, e->name_len) != 0) return;
	for (size_t k = 0; k < 8; k++) fzn_hex_byte(e->host_pubkey[k], s->hex + 2 * k);
	s->hex[16] = '\0';
	s->found = 1;
}

static const char *hostup_target(const char *named, char hex[17]) {
	/* EVERY SIBLING, however many (sec 1825). */
	struct named_sibling s = { named, hex, 0 };
	return fzn_rpc_siblings_each(&g_call, sibling_named, &s) == FZN_RPC_OK && s.found ? hex : named;
}

static int u64_arg(const char *s, uint64_t *out) {
	char *end = NULL;
	if (!s || !*s) return 0;
	errno = 0;
	const unsigned long long v = strtoull(s, &end, 10);
	if (errno || !end || *end) return 0;
	*out = (uint64_t)v;
	return 1;
}

static int own_key(char hex[65]);

/* THE MACHINES BY NAME, read before a list whose rows carry keys, sec 2198: "04be322c3928289a
 * warning" on the one machine with no screen was a number to look up in host-list. */
typedef struct {
	char key[65], name[FZN_RPC_PEER_NAME_MAX + 1];
} machine_name_t;
static machine_name_t *g_names;
static size_t g_names_n, g_names_room;

static void machine_name_put(const char *key, const char *name, size_t len) {
	if (g_names_n == g_names_room) {
		const size_t room = g_names_room ? 2 * g_names_room : 16;
		machine_name_t *grown = realloc(g_names, room * sizeof *grown);
		if (!grown) return; /* by its key, then */
		g_names = grown;
		g_names_room = room;
	}
	machine_name_t *m = &g_names[g_names_n++];
	snprintf(m->key, sizeof m->key, "%s", key);
	snprintf(m->name, sizeof m->name, "%.*s", (int)len, name);
}

static void machine_name_row(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	char key[65];
	(void)ctx;
	fzn_hex_encode(e->host_pubkey, 32, key);
	/* NO NAME is listed as the key's first sixteen: the key says more. */
	if (e->name_len && !(e->name_len == 16 && !memcmp(e->name, key, 16))) machine_name_put(key, e->name, e->name_len);
}

static void machine_names_read(void) {
	char mine[65];
	g_names_n = 0;
	if (own_key(mine)) machine_name_put(mine, "this machine", 12);
	(void)fzn_rpc_siblings_each(&g_call, machine_name_row, NULL);
}

/* `key`, 16 digits or all, as a person calls it, with its first digits where two share the name. */
static const char *machine_called(const char *key, char out[2 * FZN_RPC_PEER_NAME_MAX + 24]) {
	const machine_name_t *m = NULL;
	size_t same = 0;
	cli_safe_t safe;
	for (size_t i = 0; !m && i < g_names_n; i++)
		if (!strncmp(g_names[i].key, key, 16)) m = &g_names[i];
	for (size_t i = 0; m && i < g_names_n; i++) same += !strcmp(g_names[i].name, m->name);
	if (!m) snprintf(out, 2 * FZN_RPC_PEER_NAME_MAX + 24, "%s", key);
	else if (same > 1) snprintf(out, 2 * FZN_RPC_PEER_NAME_MAX + 24, "%s (%.8s)", cli_safe(m->name, &safe), key);
	else snprintf(out, 2 * FZN_RPC_PEER_NAME_MAX + 24, "%s", cli_safe(m->name, &safe));
	return out;
}

static const char *task_host_called(const char *key, char *out, size_t cap) {
	char name[2 * FZN_RPC_PEER_NAME_MAX + 24];
	snprintf(out, cap, "%s", machine_called(key, name));
	return out;
}

/* A ROW EACH, counted: `(none)` where nothing was listed, as other lists say. */
static void hostup_print(void *ctx, const fzn_rpc_hostup_hold_t *h) {
	char from[24], until[24], target[2 * FZN_RPC_PEER_NAME_MAX + 24], holder[2 * FZN_RPC_PEER_NAME_MAX + 24];
	(*(size_t *)ctx)++;
	printf("%s held by %s for %s: %llu s from %s", machine_called(h->target, target), machine_called(h->holder, holder), h->tag,
	       (unsigned long long)h->for_s, utc_words(h->from_s, from));
	if (h->every_s) printf(", every %llu s", (unsigned long long)h->every_s);
	if (h->until_s) printf(", standing until %s", utc_words(h->until_s, until));
	printf("\n");
}

static void alarm_print(void *ctx, const fzn_rpc_alarm_t *a) {
	/* ITS OWN ROOM: a cli_safe_t's 128 bytes cut a sentence before what it says to do. */
	char text[2 * sizeof a->text + 1], since[24], about[17], who[2 * FZN_RPC_PEER_NAME_MAX + 24];
	(*(size_t *)ctx)++;
	/* THE MACHINE IT IS ABOUT, and under it what quiets it, whole: its raiser and its subject. */
	(void)fzn_rpc_alarm_about(a, about);
	printf("%s: %s since %s%s: %s\n    %s--host %s --subject %s\n", machine_called(about, who), a->level,
	       utc_words(a->since_s, since), a->seen ? " (seen)" : "", fzn_rpc_tty_escape(a->text, strlen(a->text), text, sizeof text), a->seen ? "" : "quiet it: alarm-seen ",
	       a->host, a->subject);
}

#ifndef _WIN32
static volatile sig_atomic_t hostup_signal;
static void hostup_on_signal(int sig) { hostup_signal = sig; }

/* HOLD, WAIT FOR IT, RUN, LET GO, sec 1818: a hold of LEASE seconds written
 * again each half of it while the command runs, so a script that dies leaves
 * nothing holding past its lease. */
#define HOSTUP_LEASE_S 600u
static int do_hostup_run(const cli_opts_t *o, char **command) {
	char hex[17];
	uint64_t wait_s = 900;
	if (!o->host || !o->name || !command || !command[0]) {
		say("hostup-run requires --host H --name TAG -- COMMAND\n");
		return 2;
	}
	if (o->seconds && !u64_arg(o->seconds, &wait_s)) {
		say("--seconds is the seconds to wait for it to answer\n");
		return 2;
	}
	const char *target = hostup_target(o->host, hex);
	int rc = fzn_rpc_hostup_add(&g_call, target, o->name, HOSTUP_LEASE_S, 0, 0);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	const time_t began = time(NULL);
	time_t held_at = began;
	for (;;) {
		fzn_rpc_hostup_state_t st;
		rc = fzn_rpc_hostup_get(&g_call, target, &st);
		if (rc == FZN_RPC_OK && st.heard_known && (uint64_t)(time(NULL) - began) >= st.heard_s) break;
		if ((uint64_t)(time(NULL) - began) >= wait_s) {
			(void)fzn_rpc_hostup_remove(&g_call, target, o->name, NULL);
			say("%s did not answer in %llu s; let go\n", o->host, (unsigned long long)wait_s);
			return 1;
		}
		sleep(5);
	}
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = hostup_on_signal;
	(void)sigaction(SIGINT, &sa, NULL);
	(void)sigaction(SIGTERM, &sa, NULL);
	const pid_t child = fork();
	if (child == 0) {
		execvp(command[0], command);
		_exit(127);
	}
	int status = 0, exit_code = 1;
	if (child < 0) {
		say("could not start %s\n", command[0]);
	} else {
		for (;;) {
			const pid_t done = waitpid(child, &status, WNOHANG);
			if (done == child) break;
			if (hostup_signal) {
				(void)kill(child, hostup_signal);
				hostup_signal = 0;
			}
			if (time(NULL) - held_at >= (time_t)(HOSTUP_LEASE_S / 2)
			    && fzn_rpc_hostup_add(&g_call, target, o->name, HOSTUP_LEASE_S, 0, 0) == FZN_RPC_OK)
				held_at = time(NULL);
			sleep(1);
		}
		exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
	}
	rc = fzn_rpc_hostup_remove(&g_call, target, o->name, NULL);
	if (rc != FZN_RPC_OK) say("the hold on %s was not let go; it lapses in %u s\n", o->host, HOSTUP_LEASE_S);
	return exit_code;
}
#endif

static int do_hostup(const char *cmd, const cli_opts_t *o) {
	char hex[17];
	int rc;
	if (strcmp(cmd, "hostup-list") == 0) {
		size_t listed = 0;
		machine_names_read();
		rc = fzn_rpc_hostup_list(&g_call, hostup_print, &listed);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (!listed) printf("(none)\n");
		return 0;
	}
	if (!o->host) {
		say("%s requires --host H\n", cmd);
		return 2;
	}
	const char *target = hostup_target(o->host, hex);
	if (strcmp(cmd, "hostup-get") == 0) {
		fzn_rpc_hostup_state_t st;
		rc = fzn_rpc_hostup_get(&g_call, target, &st);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		char when[24];
		if (st.held)
			printf("held by %zu until %s", st.count, utc_words(st.until_s, when));
		else if (st.next_s)
			printf("idle, next held from %s", utc_words(st.next_s, when));
		else
			printf("idle");
		if (st.heard_known)
			printf(", heard %llu s ago\n", (unsigned long long)st.heard_s);
		else
			printf(", never heard\n");
		return 0;
	}
	if (strcmp(cmd, "hostup-on") == 0 || strcmp(cmd, "hostup-off") == 0) {
		size_t held = 0;
		rc = fzn_rpc_hostup_switch(&g_call, target, strcmp(cmd, "hostup-on") == 0, &held);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		/* OFF EXITS 0 HELD OR NOT, so a shutdown script calling it goes on. */
		if (held && strcmp(cmd, "hostup-off") == 0)
			printf("ok, held by %zu: fuzznet does not switch it off\n", held);
		else
			printf("ok\n");
		return 0;
	}
	if (!o->name) {
		say("%s requires --name TAG\n", cmd);
		return 2;
	}
	if (strcmp(cmd, "hostup-release") == 0) {
		rc = fzn_rpc_hostup_remove(&g_call, target, o->name, o->key);
	} else if (strcmp(cmd, "hostup-hold") == 0) {
		uint64_t seconds = 0, at = 0, every = 0;
		if (!u64_arg(o->seconds, &seconds) || (o->start && !u64_arg(o->start, &at))
		    || (o->every && !u64_arg(o->every, &every))) {
			say("hostup-hold requires --seconds S, and --start and --every as numbers\n");
			return 2;
		}
		rc = fzn_rpc_hostup_add(&g_call, target, o->name, seconds, at, every);
	} else {
		say("no such command: %s\n", cmd);
		return 2;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("ok\n");
	return 0;
}

static int do_alarm(const char *cmd, const cli_opts_t *o) {
	int rc;
	if (strcmp(cmd, "alarm-list") == 0) {
		size_t listed = 0;
		machine_names_read();
		rc = fzn_rpc_alarm_list(&g_call, alarm_print, &listed);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (!listed) printf("(none)\n");
		return 0;
	}
	if (!o->subject) {
		say("%s requires --subject S\n", cmd);
		return 2;
	}
	if (strcmp(cmd, "alarm-seen") == 0) {
		if (!o->host) {
			say("alarm-seen requires --host H\n");
			return 2;
		}
		/* THE MACHINE AS host-list NAMES IT, by its name or its whole key,
		 * as well as by the 16 digits alarm-list prints (sec 1982). */
		char hex[17];
		const char *host = o->host;
		if (strlen(host) == 64 && strspn(host, "0123456789abcdef") == 64) {
			memcpy(hex, host, 16);
			hex[16] = '\0';
			host = hex;
		} else if (strlen(host) != 16 || strspn(host, "0123456789abcdef") != 16) {
			host = hostup_target(host, hex);
		}
		if (strlen(host) != 16 || strspn(host, "0123456789abcdef") != 16) {
			say("no machine of yours goes by %s: --host is its name as host-list lists it, its key, or the "
			    "16 digits alarm-list prints\n",
			    o->host);
			return 1;
		}
		rc = fzn_rpc_alarm_seen(&g_call, host, o->subject);
	} else if (strcmp(cmd, "alarm-clear") == 0) {
		rc = fzn_rpc_alarm_clear(&g_call, o->subject);
	} else if (strcmp(cmd, "alarm-raise") == 0) {
		if (!o->kind || !o->text) {
			say("alarm-raise requires --kind LEVEL --text T\n");
			return 2;
		}
		if (strcmp(o->kind, "critical") && strcmp(o->kind, "error") && strcmp(o->kind, "warning")
		    && strcmp(o->kind, "note")) {
			say("--kind is critical, error, warning or note, not %s\n", o->kind);
			return 2;
		}
		rc = fzn_rpc_alarm_raise(&g_call, o->subject, o->kind, o->text);
	} else {
		say("no such command: %s\n", cmd);
		return 2;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("ok\n");
	return 0;
}

static void named_print(void *ctx, const fzn_rpc_named_t *n) {
	cli_safe_t a;
	(*(size_t *)ctx)++;
	printf("%s  %llu bytes  sha256 %s  by %s  %s\n", cli_safe(n->name, &a), (unsigned long long)n->length,
	       n->sha256, n->by, !strcmp(n->here, "-") ? "not wanted here" : n->here);
}

static int do_named(const char *cmd, const cli_opts_t *o) {
	int rc;
	if (strcmp(cmd, "named-list") == 0) {
		size_t listed = 0;
		rc = fzn_rpc_named_list(&g_call, named_print, &listed);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (!listed) printf("(none)\n");
		return 0;
	}
	if (!o->name) {
		say("%s requires --name N\n", cmd);
		return 2;
	}
	if (strcmp(cmd, "named-remove") == 0) {
		rc = fzn_rpc_named_remove(&g_call, o->name);
	} else if (strcmp(cmd, "named-add") == 0) {
		char sha[65];
		uint64_t length = 0;
		if (!o->file || o->file[0] != '/') {
			say("named-add requires --file /ABSOLUTE/PATH\n");
			return 2;
		}
		rc = fzn_rpc_named_add(&g_call, o->name, o->file, sha, &length);
		if (rc == FZN_RPC_OK) {
			printf("ok %s %llu\n", sha, (unsigned long long)length);
			return 0;
		}
	} else {
		say("no such command: %s\n", cmd);
		return 2;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("ok\n");
	return 0;
}

static int do_object_watch(const char *name);

static int do_object(const char *cmd, const cli_opts_t *o) {
	if (strcmp(cmd, "object-list") == 0) {
		static fzn_rpc_object_list_resp_t v;
		const int rc = fzn_rpc_object_list(&g_call, &v);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (!v.count) printf("no objects\n");
		for (size_t i = 0; i < v.count; i++) {
			cli_safe_t n, w;
			printf("%s = %s  (%s)\n", cli_safe(v.entries[i].name, &n),
			       v.entries[i].value[0] ? cli_safe(v.entries[i].value, &w) : "(not set)",
			       v.entries[i].allowed);
		}
		return 0;
	}
	if (!o->name) {
		say("%s requires --name N\n", cmd);
		return 2;
	}
	if (strcmp(cmd, "object-watch") == 0) return do_object_watch(o->name);
	int rc;
	if (strcmp(cmd, "object-get") == 0) {
		fzn_rpc_object_t v;
		int found = 0;
		rc = fzn_rpc_object_get(&g_call, o->name, &v, &found);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (!found) {
			say("no such object\n");
			return 1;
		}
		cli_safe_t w;
		printf("%s\n", v.value[0] ? cli_safe(v.value, &w) : "(not set)");
		return 0;
	}
	if (strcmp(cmd, "object-add") == 0) {
		rc = fzn_rpc_object_add(&g_call, o->name, o->value ? o->value : "");
	} else if (strcmp(cmd, "object-remove") == 0) {
		rc = fzn_rpc_object_remove(&g_call, o->name);
	} else if (strcmp(cmd, "object-set") == 0) {
		if (!o->value) {
			say("object-set requires --value V\n");
			return 2;
		}
		rc = fzn_rpc_object_set(&g_call, o->name, o->value);
	} else {
		/* Named, not fallen into: `object-sett` set the object until
		 * 2026-11-12, and the documented-commands gate could not see the
		 * verb at all. */
		say("no such command: %s\n", cmd);
		return 2;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(g_call.held ? "ok held (written within a second)\n" : "ok\n");
	return 0;
}

/*
 * object-watch: the object's value now, then a line each time it changes,
 * until killed -- the subscribing half of a named object, for a script on a
 * small device that acts on a lamp's word. Woken by the node's `object`
 * events, which name the object in hex; any of them reads the value again,
 * as an event only says what to read and a dropped one costs a minute at
 * most, the safety net arrivals-watch keeps for the same reason. An object
 * removed says `(removed)` once and is watched for its return. Ends with
 * status 1 if there is no such object at the start.
 */
static int do_object_watch(const char *name) {
	fzn_rpc_t *c = &g_call;
	fzn_rpc_object_t v;
	int found = 0;
	const int rc = fzn_rpc_object_get(c, name, &v, &found);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!found) {
		say("no such object\n");
		return 1;
	}
	char shown[sizeof v.value + 1];
	int shown_found = 1;
	snprintf(shown, sizeof shown, "%s", v.value);
	cli_safe_t w;
	printf("%s\n", v.value[0] ? cli_safe(v.value, &w) : "(not set)");
	fflush(stdout);
	int fd = -1;
	static fzn_rpc_node_events_t nev;
	nev.fd = -1;
	for (;;) {
		if (fd < 0) fd = fzn_rpc_node_events_open(&nev, c->node_socket) == 0 ? nev.fd : -1;
		struct pollfd p = {.fd = fd, .events = POLLIN};
		const int ready = fd >= 0 ? poll(&p, 1, 60000) : (sleep(5), 0);
		if (ready < 0 && errno != EINTR) break;
		int changed = ready == 0;
		if (ready > 0) {
			char subject[32], hex[80];
			int got;
			while ((got = fzn_rpc_node_events_next(&nev, subject, sizeof subject, hex, sizeof hex)) == 1)
				if (strcmp(subject, "object") == 0) changed = 1;
			if (got < 0) {
				fzn_rpc_node_events_close(&nev);
				fd = -1;
				changed = 1;
			}
		}
		if (!changed) continue;
		found = 0;
		if (fzn_rpc_object_get(c, name, &v, &found) != FZN_RPC_OK) continue;
		if (!found) {
			if (shown_found) printf("(removed)\n");
			shown_found = 0;
		} else if (!shown_found || strcmp(shown, v.value) != 0) {
			snprintf(shown, sizeof shown, "%s", v.value);
			shown_found = 1;
			printf("%s\n", v.value[0] ? cli_safe(v.value, &w) : "(not set)");
		}
		fflush(stdout);
	}
	fzn_rpc_node_events_close(&nev);
	return 1;
}

static int do_group_rename(const cli_opts_t *o) {
	if (!o->group || !o->name) {
		say("group-rename requires --group NAME --name NEW_NAME\n");
		return 2;
	}
	const int rc = fzn_rpc_group_rename(&g_call, o->group, strlen(o->group), o->name, strlen(o->name));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("the group is called %s now, for everyone in it\n", o->name);
	return 0;
}

static int do_group_earlier(const cli_opts_t *o) {
	const int on = o->earlier && strcmp(o->earlier, "on") == 0;
	if (!o->group || !o->earlier || (!on && strcmp(o->earlier, "off") != 0)) {
		say("group-earlier requires --group NAME --earlier on|off\n");
		return 2;
	}
	const int rc = fzn_rpc_group_earlier(&g_call, o->group, strlen(o->group), on);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(on ? "a member added later gets what retention still holds\n"
	          : "a member added later starts from their joining\n");
	return 0;
}

static int do_retention(const char *cmd, const cli_opts_t *o) {
	if (strcmp(cmd, "retention-list") == 0) {
		static char text[FZN_RPC_REPLY_MAX];
		size_t len = 0;
		const int rc = fzn_rpc_retention_list(&g_call, text, sizeof text, &len);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		fputs(len ? text : "no retention rules on this node\n", stdout);
		return 0;
	}
	if (!o->rule) {
		say("%s requires --rule RULE\n", cmd);
		return 2;
	}
	const int add = strcmp(cmd, "retention-add") == 0;
	/* PAST THE ESTATE'S BOUNDS, sec 2069: the node refuses it, saying what it weighs, unless
	 * --force says it is meant. The estate's rules with --estate. */
	const int rc = add && o->force  ? fzn_rpc_rule_add_forced(&g_call, o->estate, o->rule, strlen(o->rule))
	               : o->estate      ? fzn_rpc_rule_change(&g_call, 1, add, o->rule, strlen(o->rule))
	               : add            ? fzn_rpc_retention_add(&g_call, o->rule, strlen(o->rule))
	                                : fzn_rpc_retention_remove(&g_call, o->rule, strlen(o->rule));
	if (rc != FZN_RPC_OK) {
		if (add && !o->force && strncmp(g_call.error, "too heavy", 9) == 0)
			say("retention-add: add it with --force to apply it anyway\n");
		return call_failed(rc);
	}
	printf("%s: %s\n", add ? "added" : "removed", o->rule);
	return 0;
}

/* BYTES SAID, as the node's refusal says them. */
static const char *weigh_bytes(uint64_t n, char *out, size_t cap) {
	static const char *const unit[] = {"KB", "MB", "GB", "TB", "PB", "EB"};
	double v = (double)n;
	int u = -1;
	if (n < 1024u) {
		snprintf(out, cap, "%llu bytes", (unsigned long long)n);
		return out;
	}
	while (v >= 1024.0 && u < 5) {
		v /= 1024.0;
		u++;
	}
	snprintf(out, cap, v < 10.0 ? "%.1f %s" : "%.0f %s", v, unit[u]);
	return out;
}

/* WHAT A RULE WOULD WEIGH, sec 2069: the estimate in lines, nothing changed. 0, or 2 where it
 * is past the estate's bounds and `retention-add` would refuse it. */
static int do_rule_weigh(const cli_opts_t *o) {
	char a[24], b[24], c[24];
	fzn_rpc_weigh_t w;
	if (!o->rule) {
		say("rule-weigh requires --rule RULE\n");
		return 2;
	}
	const int rc = fzn_rpc_rule_weigh(&g_call, o->estate, o->rule, strlen(o->rule), &w);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!w.weighed) {
		printf("not weighed: this host holds nothing of that kind to weigh it by\n");
		return 0;
	}
	if (w.data == FZN_RPC_WEIGH_COPIES) {
		printf("copies held here: %s, now %s; %s to fetch, once\n", weigh_bytes(w.here_then, a, sizeof a),
		       weigh_bytes(w.here_now, b, sizeof b), weigh_bytes(w.here_then - w.here_now, c, sizeof c));
		if (w.heavy)
			printf("too heavy: past the estate's bound of %s more held (weigh/stored); the setting is taken all the "
			       "same\n", weigh_bytes(w.stored_max, a, sizeof a));
		return w.heavy ? 2 : 0;
	}
	printf("reaches %llu of %llu hosts, %llu of %llu machines\n", (unsigned long long)w.reached_hosts,
	       (unsigned long long)w.hosts, (unsigned long long)w.reached_machines, (unsigned long long)w.machines);
	printf("held by one host it reaches: %s, now %s\n", weigh_bytes(w.here_then, a, sizeof a),
	       weigh_bytes(w.here_now, b, sizeof b));
	printf("held by the estate: %s, now %s\n", weigh_bytes(w.stored_then, a, sizeof a), weigh_bytes(w.stored_now, b, sizeof b));
	printf("moved a day between hosts: %s, now %s\n", weigh_bytes(w.moved_then, a, sizeof a),
	       weigh_bytes(w.moved_now, b, sizeof b));
	if (w.grows_then || w.grows_now)
		printf("growing without end: %s a day, now %s\n", weigh_bytes(w.grows_then, a, sizeof a),
		       weigh_bytes(w.grows_now, b, sizeof b));
	if (w.gone) printf("removed here at the next pass: %s\n", weigh_bytes(w.gone, a, sizeof a));
	if (w.bound) printf("at most: it chooses lines, and was weighed as whole segments\n");
	if (w.heavy)
		printf("too heavy: past the estate's bounds of %s more held and %s more moved a day (weigh/stored, "
		       "weigh/moved); retention-add refuses it without --force\n",
		       weigh_bytes(w.stored_max, a, sizeof a), weigh_bytes(w.moved_max, b, sizeof b));
	return w.heavy ? 2 : 0;
}

/*
 * rule-budget, rule-evaluate, rule-suspend, rule-resume, rule-keep and
 * rule-unkeep (fuzznet sec 2081): what one rule may cost, the rules judged
 * against it, a rule too heavy stopped and let run again.
 */
static const char *const rule_states[] = { "ok", "heavy", "suspended" };

static const char *rule_held_words(uint64_t us, char *out, size_t cap) {
	snprintf(out, cap, "%llu.%03llu s", (unsigned long long)(us / 1000000u), (unsigned long long)(us % 1000000u / 1000u));
	return out;
}

static int rule_budget_one(void *ctx, const fzn_rpc_rule_budget_t *r) {
	int *worst = ctx;
	char label[4 * sizeof r->label], a[24], b[24], c[24], d[24], e[24], f[24];
	fzn_rpc_tty_escape(r->label, strlen(r->label), label, sizeof label);
	printf("%s %s %s%s %s\n", r->id, r->cls, r->state >= 0 && r->state <= 2 ? rule_states[r->state] : "?",
	       r->kept ? " (never suspended by its load)" : "", label[0] ? label : "(no words)");
	printf("  last day: moved %s of %s, stored %s of %s, held %s of %s\n", weigh_bytes(r->moved, a, sizeof a),
	       r->budget_moved ? weigh_bytes(r->budget_moved, b, sizeof b) : "no budget", weigh_bytes(r->stored, c, sizeof c),
	       r->budget_stored ? weigh_bytes(r->budget_stored, d, sizeof d) : "no budget", rule_held_words(r->held_us, e, sizeof e),
	       r->budget_held_us ? rule_held_words(r->budget_held_us, f, sizeof f) : "no budget");
	if (r->state > *worst) *worst = r->state;
	return 1;
}

static int do_rule_budget(void) {
	int worst = 0, rc = fzn_rpc_rule_budgets(&g_call, rule_budget_one, &worst);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	return worst ? 2 : 0;
}

#define RULE_EVALUATED_MAX 512
static struct rule_evaluated_row {
	fzn_rpc_rule_evaluated_t r;
	uint64_t moved, stored, held_us;
	size_t hosts, heavy;
} g_evaluated[RULE_EVALUATED_MAX];
static size_t g_evaluated_count;
static fzn_rpc_rule_budget_t g_budget_of_rule; /* the budget, as this host's rows say it */
static int g_budget_known;

static int rule_evaluated_one(void *ctx, const fzn_rpc_rule_evaluated_t *r) {
	(void)ctx;
	if (g_evaluated_count < RULE_EVALUATED_MAX) {
		struct rule_evaluated_row *e = &g_evaluated[g_evaluated_count++];
		memset(e, 0, sizeof *e);
		e->r = *r;
	}
	return 1;
}

static int rule_budget_seen(void *ctx, const fzn_rpc_rule_budget_t *r) {
	(void)ctx;
	if (!g_budget_known) {
		g_budget_of_rule = *r;
		g_budget_known = 1;
	}
	return 1;
}

/* ONE HOST'S LOAD of each rule evaluated, added, and whether it passes the budget there. */
static int rule_evaluated_host(void *ctx, const fzn_rpc_rule_load_t *r) {
	(void)ctx;
	for (size_t i = 0; i < g_evaluated_count; i++) {
		struct rule_evaluated_row *e = &g_evaluated[i];
		uint64_t moved, held;
		if (strcmp(e->r.id, r->id) != 0) continue;
		moved = r->day[1] + r->day[2] + r->day[4] + r->day[5];
		held = r->day[8];
		e->moved += moved;
		e->stored += r->day[6];
		e->held_us += held;
		e->hosts++;
		if (g_budget_known
		    && ((g_budget_of_rule.budget_moved && moved > g_budget_of_rule.budget_moved)
		        || (g_budget_of_rule.budget_stored && r->day[6] > g_budget_of_rule.budget_stored)
		        || (g_budget_of_rule.budget_held_us && held > g_budget_of_rule.budget_held_us)))
			e->heavy++;
		return 1;
	}
	return 1;
}

static int do_rule_evaluate(const cli_opts_t *o) {
	static const char *const scopes[] = { "this host's", "the estate's", "a default, no rule" };
	size_t unreached = 0, total = 0;
	int worst = 0, rc;
	g_evaluated_count = 0;
	g_budget_known = 0;
	fprintf(stderr, "weighing every rule in force...\n");
	rc = fzn_rpc_rule_evaluate(&g_call, rule_evaluated_one, NULL);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (o->estate) {
		rc = fzn_rpc_rule_budgets(&g_call, rule_budget_seen, NULL);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		/* THIS HOST'S LOAD, then each of the estate's: summed by id. */
		if (fzn_rpc_rule_load(&g_call, NULL, rule_evaluated_host, NULL, &total) != FZN_RPC_OK) unreached++;
		g_rule_hosts.n = 0;
		rc = fzn_rpc_siblings_each(&g_call, rule_host, &g_rule_hosts);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		for (size_t i = 0; i < g_rule_hosts.n; i++)
			if (fzn_rpc_rule_load(&g_call, g_rule_hosts.keys[i], rule_evaluated_host, NULL, &total) != FZN_RPC_OK) unreached++;
	}
	if (!g_evaluated_count) printf("no retention rule is in force here, and no default made load\n");
	for (size_t i = 0; i < g_evaluated_count; i++) {
		const struct rule_evaluated_row *e = &g_evaluated[i];
		char rule[4 * sizeof e->r.rule], a[24], b[24], c[24], d[24], f[24], g[24];
		fzn_rpc_tty_escape(e->r.rule, strlen(e->r.rule), rule, sizeof rule);
		printf("%s %s %s: %s\n", e->r.id, e->r.state >= 0 && e->r.state <= 2 ? rule_states[e->r.state] : "?",
		       e->r.scope >= 0 && e->r.scope <= 2 ? scopes[e->r.scope] : "?", rule);
		if (e->r.held) {
			char by[4 * sizeof e->r.by];
			fzn_rpc_tty_escape(e->r.by, strlen(e->r.by), by, sizeof by);
			printf("  suspended %s: %s%s%.8s\n", e->r.held == 1 ? "for the estate" : "on that host alone", by[0] ? by : "-",
			       e->r.setter[0] ? ", the word of host " : "", e->r.setter);
		}
		if (e->r.scope == 2) printf("  weighed: nothing to weigh, it is what no rule names\n");
		else if (!e->r.weighed) printf("  weighed: not weighed, this host holds nothing of its kind to weigh it by\n");
		else
			printf("  weighed: the estate holds %s more, moves %s more a day%s%s%s\n", weigh_bytes(e->r.est_stored, a, sizeof a),
			       weigh_bytes(e->r.est_moved, b, sizeof b), e->r.est_grows ? ", grows " : "",
			       e->r.est_grows ? weigh_bytes(e->r.est_grows, c, sizeof c) : "", e->r.est_grows ? " a day without end" : "");
		printf("  measured here, last day: moved %s, stored %s, held %s\n", weigh_bytes(e->r.moved, a, sizeof a),
		       weigh_bytes(e->r.stored, d, sizeof d), rule_held_words(e->r.held_us, f, sizeof f));
		if (o->estate)
			printf("  measured on %zu host%s, last day: moved %s, stored %s, held %s; heavy on %zu\n", e->hosts,
			       e->hosts == 1 ? "" : "s", weigh_bytes(e->moved, a, sizeof a), weigh_bytes(e->stored, d, sizeof d),
			       rule_held_words(e->held_us, g, sizeof g), e->heavy);
		if (e->r.state > worst) worst = e->r.state;
		if (o->estate && e->heavy && !worst) worst = 1;
	}
	if (unreached) printf("%zu host(s) did not answer, and are not in these sums\n", unreached);
	return worst ? 2 : 0;
}

static int do_rule_hold(const cli_opts_t *o, int what, const char *name) {
	if (!o->rule || strlen(o->rule) != 16u) {
		say("%s requires --rule ID, the rule's 16 hex as rule-budget names it\n", name);
		return 2;
	}
	const int rc = fzn_rpc_rule_hold(&g_call, o->rule, what);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("%s %s\n", o->rule,
	       what == FZN_RPC_RULE_SUSPEND  ? "suspended: it asks and serves nothing new on any host, and keeps what it holds"
	       : what == FZN_RPC_RULE_RESUME ? "resumed"
	       : what == FZN_RPC_RULE_KEEP   ? "kept running whatever its load"
	                                     : "suspended again by its load where it runs far past its budget");
	return 0;
}

static int do_group_delete(const cli_opts_t *o) {
	if (!o->group) {
		say("group-delete requires --group NAME\n");
		return 2;
	}
	if (!length_in(o->group, 1, FZN_RPC_PEER_NAME_MAX)) {
		say("invalid name\n");
		return 1;
	}
	const int rc = fzn_rpc_group_delete(&g_call, o->group, strlen(o->group));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* `remove group` is a leave, its own act in the group's log, so the
	 * others do not go on listing you. */
	printf("group left (its name and shares forgotten here)\n");
	return 0;
}

static int do_group_list(void) {
	static fzn_rpc_group_list_resp_t v;
	const int rc = fzn_rpc_group_list(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (v.count == 0) printf("(no groups)\n");
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_group_list_entry_t *e = &v.entries[i];
		printf("%s  members=%zu  admin=%s  chat_id=", e->name, e->member_count,
		       e->is_admin ? "yes" : "no");
		print_hex(e->chat_id, sizeof(e->chat_id));
		printf("\n");
	}
	return 0;
}

static int do_group_send(const cli_opts_t *o) {
	if (!o->group || !o->text) {
		say("group-send requires --group NAME|ID --text TEXT\n");
		return 2;
	}
	/* A GROUP BY ITS ID, 64 hex, as --to takes a key: a name two groups share
	 * names neither (fuzzypickles, 20261223T2145Z); the call sends by id. */
	if ((!length_in(o->group, 1, FZN_RPC_PEER_NAME_MAX) && strlen(o->group) != 64u)
	    || !length_in(o->text, 1, FZN_RPC_PEER_TEXT_MAX)) {
		say("invalid group name or id, or text\n");
		return 1;
	}
	char words[FZN_RPC_PEER_TEXT_MAX + 1];
	size_t words_len = 0;
	if (names_marked(o->group, o->text, words, sizeof words, &words_len)) return 1;
	if (!later_wanted(o)) return 2;
	const int rc = fzn_rpc_group_send(&g_call, o->group, strlen(o->group), words, words_len);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	sent_said("message sent");
	return 0;
}

static int do_group_history_show(const cli_opts_t *o) {
	if (!o->group) {
		say("group-history-show requires --group NAME\n");
		return 2;
	}
	/* --peer defaults to empty, meaning "my own sent messages". */
	const char *peer = o->peer ? o->peer : "";
	if (!length_in(o->group, 1, FZN_RPC_PEER_NAME_MAX) || strlen(peer) > CLI_WHO_MAX) {
		say("invalid name\n");
		return 1;
	}
	static fzn_rpc_group_history_show_resp_t v;
	const int rc = fzn_rpc_group_history_show(&g_call, o->group, strlen(o->group), peer, strlen(peer), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("high water seq: %llu\n", (unsigned long long)v.high_water_seq);
	if (v.count == 0) printf("(no messages)\n");
	struct names_kept names = {NULL, 0, 0};
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_group_history_entry_t *e = &v.entries[i];
		char safe[2 * FZN_RPC_PEER_TEXT_MAX + 1];
		fzn_rpc_inbox_entry_t line;
		memset(&line, 0, sizeof line);
		line.text_len = strlen(e->text) < sizeof line.text ? strlen(e->text) : sizeof line.text - 1;
		memcpy(line.text, e->text, line.text_len);
		names_said(&names, o->group, &line);
		printf("%llu %s\n", (unsigned long long)e->seq,
		       fzn_rpc_tty_escape(line.text, line.text_len, safe, sizeof safe));
	}
	free(names.people);
	return 0;
}

static int do_host_join_request(const cli_opts_t *o) {
	if (!o->name) {
		say("host-join-request requires --name NAME\n");
		return 2;
	}
	warn_if_unusable_as_sibling(o->name);
	const char *address = o->address ? o->address : "";
	if (!length_in(o->name, 1, FZN_RPC_HOST_NAME_MAX) || strlen(address) > FZN_RPC_PEER_ADDRESS_MAX) {
		say("invalid host name (must be 1-%d bytes)\n", FZN_RPC_HOST_NAME_MAX);
		return 2;
	}
	static fzn_rpc_host_join_request_resp_t v;
	const int rc = fzn_rpc_host_join_request(&g_call, o->name, strlen(o->name), address, strlen(address), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* Carried to the approving host's host-join-approve, by --request-blob
	 * HEX. */
	print_blob("join request blob", v.blob, v.blob_len, 0);
	return 0;
}

static int do_host_join_approve(const cli_opts_t *o) {
	if (!o->request_blob) {
		say("host-join-approve requires --request-blob HEX\n");
		return 2;
	}
	uint8_t blob[FZN_RPC_JOIN_REQUEST_BLOB_LEN];
	size_t blob_len;
	if (fzn_hex_decode_var(o->request_blob, blob, sizeof(blob), &blob_len) != 0) {
		say("--request-blob is not hex, or is too long\n");
		return 2;
	}
	const char *address = o->address ? o->address : "";
	if (strlen(address) > FZN_RPC_PEER_ADDRESS_MAX) {
		say("failed to build request\n");
		return 1;
	}
	static fzn_rpc_host_join_approve_resp_t v;
	const int rc = fzn_rpc_host_join_approve(&g_call, blob, blob_len, address, strlen(address), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* Carried back to the new host's host-join-install, by --approval-blob
	 * HEX. */
	print_blob("join approval blob", v.blob, v.blob_len, 0);

	if (v.conferred_count > 0) {
		printf("conferred:");
		for (size_t i = 0; i < v.conferred_count; i++) {
			printf(" %s", fzn_rpc_capability_type_name((fzn_rpc_capability_type_t)v.conferred[i]));
		}
		printf("\n");
	}
	/* The approval can succeed while the sibling entry quietly does not
	 * happen -- a name another device already has, an address the joiner
	 * never supplied -- and refusing the join over a registry entry would
	 * be worse; saying nothing was. */
	if (!v.registered) {
		say(
		        "warning: the joining host was NOT recorded as a sibling: no address "
		        "was given on either side. Give one and approve again.\n");
	}
	return 0;
}

static int do_host_invite(void) {
	char code[512];
	const int rc = fzn_rpc_device_invite(&g_call, code, sizeof code);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("%s\n", code);
	return 0;
}

/*
 * THE ESTATE'S GOVERNANCE from a command line (fuzznet secs 1023, 1261):
 * what the window shows on its Estate page through fuzznet's governance
 * view, for a person on SSH or a headless box, who has no window. The node
 * lists and decides; this asks and prints. A staged change reverts at its
 * deadline unless somebody confirms it, which on a box with no screen was
 * not possible from this tree's clients before 2026-11-25.
 *
 * Words a node or another host wrote -- a setting's cell and value, a
 * staged change's key -- are escaped before they reach the terminal.
 */
typedef struct {
	char s[2 * FZN_RPC_GOVERNANCE_WORD + 1];
} cli_word_t;
static const char *cli_word(const char *text, cli_word_t *buf) {
	return fzn_rpc_tty_escape(text, strlen(text), buf->s, sizeof buf->s);
}

static int do_estate_show(void) {
	static fzn_rpc_roots_t roots;
	static fzn_rpc_votes_t votes;
	static fzn_rpc_setting_votes_t settings;
	static fzn_rpc_successions_t successions;
	static fzn_rpc_staged_t staged;
	static fzn_rpc_presets_t presets;
	cli_word_t a, b, c;
	int rc = fzn_rpc_roots(&g_call, &roots);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("roots (%zu), k %u -- votes it takes to revoke a host:\n", roots.count, roots.k);
	for (size_t i = 0; i < roots.count; i++)
		printf("  %s%s%s\n", roots.root[i].key, roots.root[i].acting ? "  (this host acts as it)" : "",
		       roots.root[i].fallback ? "  (a fallback: what it alone asks waits a week)" : "");
	if (roots.more) printf("  ... and more than %d\n", FZN_RPC_GOVERNANCE_MAX);

	if ((rc = fzn_rpc_votes(&g_call, &votes)) != FZN_RPC_OK) return call_failed(rc);
	printf("votes to revoke (%zu):\n", votes.count);
	for (size_t i = 0; i < votes.count; i++)
		printf("  against %.16s by %.16s%s\n", votes.vote[i].against, votes.vote[i].voter,
		       votes.vote[i].withdrawn ? "  (withdrawn)" : "");
	if (votes.more) printf("  ... and more than %d\n", FZN_RPC_GOVERNANCE_MAX);

	if ((rc = fzn_rpc_setting_votes(&g_call, &settings)) != FZN_RPC_OK) return call_failed(rc);
	printf("votes on a host's setting (%zu):\n", settings.count);
	for (size_t i = 0; i < settings.count; i++)
		printf("  %s = %s by %.16s (version %llu)\n", cli_word(settings.vote[i].cell, &a),
		       cli_word(settings.vote[i].value, &b), settings.vote[i].voter,
		       (unsigned long long)settings.vote[i].version);
	if (settings.more) printf("  ... and more than %d\n", FZN_RPC_GOVERNANCE_MAX);

	if ((rc = fzn_rpc_successions(&g_call, &successions)) != FZN_RPC_OK) return call_failed(rc);
	printf("re-keys (%zu):\n", successions.count);
	for (size_t i = 0; i < successions.count; i++)
		printf("  %s -> %s  %s\n", successions.rekey[i].old_key, successions.rekey[i].new_key,
		       cli_word(successions.rekey[i].state, &a));
	if (successions.more) printf("  ... and more than %d\n", FZN_RPC_GOVERNANCE_MAX);

	if ((rc = fzn_rpc_staged(&g_call, &staged)) != FZN_RPC_OK) return call_failed(rc);
	printf("staged changes, reverting at their deadline unless confirmed (%zu):\n", staged.count);
	for (size_t i = 0; i < staged.count; i++) {
		/* The node says the deadline in milliseconds since 1970; a person
		 * reads a time. Anything else it says is printed as it came. */
		char when[40];
		unsigned long long ms = 0;
		struct tm tm;
		time_t secs;
		const int as_time = parse_count(staged.change[i].deadline, ~0ull, &ms) == 0 &&
		                    (secs = (time_t)(ms / 1000u)) > 0 && gmtime_r(&secs, &tm) &&
		                    strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm) > 0;
		if (!as_time) snprintf(when, sizeof when, "%s", cli_word(staged.change[i].deadline, &c));
		printf("  %s  token %s  until %s\n", cli_word(staged.change[i].key, &a),
		       cli_word(staged.change[i].token, &b), when);
	}
	if (staged.more) printf("  ... and more than %d\n", FZN_RPC_GOVERNANCE_MAX);

	if ((rc = fzn_rpc_presets(&g_call, &presets)) != FZN_RPC_OK) return call_failed(rc);
	printf("profile: %s", cli_word(presets.current, &a));
	if (presets.count) {
		printf("  (choices:");
		for (size_t i = 0; i < presets.count; i++) printf(" %s", cli_word(presets.choice[i], &a));
		printf(")");
	}
	printf("\n");
	return 0;
}

/* One act on the estate, each the node's to allow: it refuses in its own
 * words what this host may not do, and those are printed as they come. */
/* A MACHINE AS host-list PRINTS IT, sec 1983: its key, 64 hex, or the name
 * host-list gives it, where one machine alone has that name. 1 with `key`
 * filled; 0 said, naming what was given -- a name two machines share is
 * refused, as a contact's is (sec 893), and none is told where to look. */
struct host_seek {
	const char *want;
	uint8_t key[32];
	size_t found;
};

static void host_seek_one(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	struct host_seek *s = ctx;
	if (e->name_len != strlen(s->want) || memcmp(e->name, s->want, e->name_len) != 0) return;
	if (!s->found++) memcpy(s->key, e->host_pubkey, 32);
}

static int host_named(const char *cmd, const char *given, uint8_t key[32]) {
	cli_safe_t n;
	if (!given || !*given) {
		say("%s requires --host MACHINE, its name or key as host-list prints it\n", cmd);
		return 0;
	}
	if (strlen(given) == 64 && hex_decode(given, key, 32) == 0) return 1;
	struct host_seek s = { given, { 0 }, 0 };
	const int rc = fzn_rpc_siblings_each(&g_call, host_seek_one, &s);
	if (rc != FZN_RPC_OK) {
		(void)call_failed(rc);
		return 0;
	}
	if (s.found == 1) {
		memcpy(key, s.key, 32);
		return 1;
	}
	if (s.found)
		say("%s: %zu of your machines are named %s: give its key, as host-list prints it\n", cmd, s.found,
		    cli_safe(given, &n));
	else
		say("%s: no machine of yours is named %s (host-list lists them, each by name and key)\n", cmd,
		    cli_safe(given, &n));
	return 0;
}

static int do_estate_act(const char *cmd, const cli_opts_t *o) {
	int rc;
	if (strcmp(cmd, "estate-confirm") == 0 || strcmp(cmd, "estate-succession-confirm") == 0 ||
	    strcmp(cmd, "estate-root-add") == 0 || strcmp(cmd, "estate-root-remove") == 0 ||
	    strcmp(cmd, "estate-vote") == 0) {
		if (!o->key || !length_in(o->key, 1, FZN_RPC_GOVERNANCE_WORD)) {
			say("%s requires --key %s\n", cmd,
			        strcmp(cmd, "estate-confirm") == 0 ? "TOKEN (as estate-show lists it)"
			                                    : "MACHINE (its name or key, as host-list prints it)");
			return 2;
		}
		/* A MACHINE BY ITS NAME where a key is asked (sec 1983): a root added
		 * or removed, a vote against one. A word that is no machine's name
		 * goes on as given, which the node reads or refuses. */
		const char *key_given = o->key;
		char named_hex[65];
		uint8_t named_key[32];
		struct host_seek seek = { o->key, { 0 }, 0 };
		if ((strcmp(cmd, "estate-root-add") == 0 || strcmp(cmd, "estate-root-remove") == 0 ||
		     strcmp(cmd, "estate-vote") == 0) && strlen(o->key) != 64 &&
		    fzn_rpc_siblings_each(&g_call, host_seek_one, &seek) == FZN_RPC_OK && seek.found) {
			if (!host_named(cmd, o->key, named_key)) return 1;
			fzn_hex_encode(named_key, 32, named_hex);
			key_given = named_hex;
		}
		const size_t n = strlen(key_given);
		if (strcmp(cmd, "estate-confirm") == 0) rc = fzn_rpc_staged_confirm(&g_call, o->key, n);
		else if (strcmp(cmd, "estate-succession-confirm") == 0)
			rc = fzn_rpc_succession_confirm(&g_call, key_given, n);
		else if (strcmp(cmd, "estate-vote") == 0) rc = fzn_rpc_vote_against(&g_call, key_given, n);
		else {
			/* SIGNED, AND NOT YET SO, sec 2034 (and sec 2026's removal): "done" was said where k
			 * wanted more of those in charge. */
			const int add = strcmp(cmd, "estate-root-add") == 0;
			size_t wants = 0;
			rc = fzn_rpc_root_change_wants(&g_call, add, key_given, n, &wants);
			if (rc == FZN_RPC_OK && wants) {
				printf(add ? "signed: %.16s is not in charge until %zu more of your devices in charge put it in too. "
				             "Run estate-root-add --key %s on another of them\n"
				           : "signed: %.16s stays in charge until %zu more of your devices in charge take it out too. "
				             "Run estate-root-remove --key %s on another of them\n",
				       key_given, wants, key_given);
				return 1;
			}
		}
	} else if (strcmp(cmd, "estate-quorum") == 0) {
		unsigned long long k = 0;
		if (parse_count(o->value, 255, &k) != 0 || k == 0) {
			say("estate-quorum requires --value K, a whole number of votes from 1\n");
			return 2;
		}
		rc = fzn_rpc_quorum_set(&g_call, (unsigned)k);
	} else if (strcmp(cmd, "estate-vote-setting") == 0) {
		/* A HOST'S SETTING VOTED FOR TOO, sec 1696: the cell and value as
		 * estate-show prints them, sent as the window's governance view
		 * sends its row, `HOST SETTING VALUE`. */
		static char line[2 * FZN_RPC_GOVERNANCE_WORD + 4];
		const char *host = o->key && !strncmp(o->key, "vote/", 5) ? o->key + 5 : NULL;
		const char *slash = host ? strchr(host, '/') : NULL;
		if (!slash || slash == host || !slash[1] || !length_in(o->key, 1, FZN_RPC_GOVERNANCE_WORD) || !o->value
		    || !length_in(o->value, 1, FZN_RPC_GOVERNANCE_WORD) || strchr(o->value, ' ')) {
			say("estate-vote-setting requires --key vote/HOST/KEY and --value VALUE, as estate-show lists them\n");
			return 2;
		}
		const int n = snprintf(line, sizeof line, "%.*s %s %s", (int)(slash - host), host, slash + 1, o->value);
		if (n < 0 || (size_t)n >= sizeof line) {
			say("estate-vote-setting: the vote is too long\n");
			return 1;
		}
		rc = fzn_rpc_vote_setting(&g_call, line, (size_t)n);
	} else { /* estate-profile */
		if (!o->value || !length_in(o->value, 1, 63)) {
			say("estate-profile requires --value NAME (estate-show lists the choices)\n");
			return 2;
		}
		rc = fzn_rpc_preset_choose(&g_call, o->value, strlen(o->value));
	}
	if (rc != FZN_RPC_OK && strcmp(cmd, "estate-root-add") == 0) {
		uint64_t seconds = 0;
		int held_rc = 0;
		(void)call_failed(rc);
		/* A SPARE IN HAND, and refused all the same: it only takes out (sec 1870), which
		 * fuzzypickles met with every device in charge lost and the spare in hand. */
		if (fzn_rpc_spare_held(&g_call, &seconds, &held_rc) == 1)
			printf("the spare in hand takes devices out and puts none in charge: a backup of a device that was in "
			       "charge, restored, is what can\n");
		return 1;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("done: %s\n", cmd);
	return 0;
}

static int do_host_invite_confirm(const cli_opts_t *o) {
	const int on = o->value && strcmp(o->value, "on") == 0;
	if (!o->value || (!on && strcmp(o->value, "off") != 0)) {
		say("host-invite-confirm requires --value on|off\n");
		return 2;
	}
	const int rc = fzn_rpc_device_confirm_set(&g_call, on);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(on ? "a device waits for a word here\n" : "a code alone lets a device in\n");
	return 0;
}

static int do_host_invite_waiting(void) {
	/* AS MANY AS WAIT, told how many and asked again with room (sec 1825). */
	size_t room = 16, count = 0;
	uint8_t (*keys)[32] = malloc(room * 32);
	if (!keys) {
		say("out of memory\n");
		return 1;
	}
	int rc;
	while ((rc = fzn_rpc_device_waiting(&g_call, keys, room, &count)) == FZN_RPC_ERR_BUFFER_TOO_SMALL) {
		uint8_t (*more)[32] = realloc(keys, count * 32);
		if (!more) break;
		keys = more;
		room = count;
	}
	if (rc != FZN_RPC_OK) {
		free(keys);
		return call_failed(rc);
	}
	for (size_t i = 0; i < count; i++) {
		print_hex(keys[i], 32);
		printf("\n");
	}
	if (!count) printf("no device is waiting\n");
	free(keys);
	return 0;
}

static int do_host_invite_answer(const cli_opts_t *o, int let_in) {
	uint8_t key[32];
	/* A DEVICE WAITING TO JOIN is no machine of this user's yet, so has no name
	 * host-list prints: its key as host-invite-waiting prints it (sec 2055). */
	if (!o->host || strlen(o->host) != 64 || hex_decode(o->host, key, sizeof key) != 0) {
		say("%s requires --host KEY, the device's key as host-invite-waiting prints it\n",
		    let_in ? "host-invite-grant" : "host-invite-refuse");
		return 2;
	}
	const int rc = fzn_rpc_device_answer(&g_call, key, let_in);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(let_in ? "let in\n" : "turned away\n");
	return 0;
}

static void invite_line(void *ctx, const fzn_rpc_invite_t *one) {
	char until[24], device[65];
	size_t *count = ctx;
	utc_words(one->expires_at_s, until);
	fzn_hex_encode(one->device, 32, device);
	printf("%s\tuntil %s\t%s\t%s%s\n", one->id, until, one->machine[0] ? one->machine : "any machine",
	       one->state == FZN_RPC_INVITE_GRANTED ? "let in, not come yet: "
	       : one->state == FZN_RPC_INVITE_WAITS ? "waits for host-invite-grant: " : "nobody has asked",
	       one->state == FZN_RPC_INVITE_OPEN ? "" : device);
	(*count)++;
}

static int do_host_invite_list(void) {
	size_t count = 0;
	const int rc = fzn_rpc_invites(&g_call, invite_line, &count);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!count) printf("no invite is open\n");
	return 0;
}

static int do_host_invite_end(const cli_opts_t *o) {
	if (!o->id || !o->id[0]) {
		say("host-invite-end requires --id NAME, as host-invite-list says it\n");
		return 2;
	}
	const int rc = fzn_rpc_invite_end(&g_call, o->id);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("ended\n");
	return 0;
}

/* A HOST ITS MACHINE'S OWN, sec 1900: said, or asked with no --value. */
static int do_host_machine_own(const cli_opts_t *o) {
	uint8_t key[32];
	int own = 0;
	/* BY ITS NAME OR KEY as host-list prints it (sec 2055). */
	if (!o->host || !*o->host || (o->value && strcmp(o->value, "on") != 0 && strcmp(o->value, "off") != 0)) {
		say("host-machine-own requires --host MACHINE, its name or key as host-list prints it, and --value on|off "
		    "to change it\n");
		return 2;
	}
	if (!host_named("host-machine-own", o->host, key)) return 1;
	if (o->value) {
		const int rc = fzn_rpc_host_machine_own_set(&g_call, key, strcmp(o->value, "on") == 0);
		if (rc != FZN_RPC_OK) return call_failed(rc);
	}
	const int rc = fzn_rpc_host_machine_own(&g_call, key, &own);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(own ? "its machine's own, and nobody's device\n" : "a device of this user's\n");
	return 0;
}

static int do_fork_list(void) {
	static fzn_rpc_fork_side_t *sides;
	static size_t room;
	size_t count = 0;
	int rc;
	EVERY_ROW(rc, sides, room, count, fzn_rpc_fork_list(&g_call, sides, room, &count));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!count) printf("nothing was decided apart\n");
	for (size_t i = 0; i < count; i++) {
		cli_safe_t value;
		printf("%s\t%s\t", sides[i].subject, cli_safe(sides[i].value, &value));
		print_hex(sides[i].host, 32);
		printf("\n");
	}
	return 0;
}

static int do_fork_settle(const cli_opts_t *o) {
	if (!o->subject || !o->value) {
		say("fork-settle requires --subject S --value V\n");
		return 2;
	}
	const int rc = fzn_rpc_fork_settle(&g_call, o->subject, o->value);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("decided: %s\n", o->value);
	return 0;
}

static int do_host_join(const cli_opts_t *o) {
	if (!o->code) {
		say("host-join requires --code FZI1:...\n");
		return 2;
	}
	int joined = 0;
	const int rc = fzn_rpc_device_join(&g_call, o->code, strlen(o->code), &joined);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(joined ? "joined\n" : "still asking the host; the node goes on for five minutes\n");
	return 0;
}

static int do_host_join_install(const cli_opts_t *o) {
	if (!o->approval_blob) {
		say("host-join-install requires --approval-blob HEX\n");
		return 2;
	}
	uint8_t blob[FZN_RPC_JOIN_APPROVAL_BLOB_LEN];
	size_t blob_len;
	if (fzn_hex_decode_var(o->approval_blob, blob, sizeof(blob), &blob_len) != 0) {
		say("--approval-blob is not hex, or is too long\n");
		return 2;
	}
	static fzn_rpc_host_join_install_resp_t v;
	const int rc = fzn_rpc_host_join_install(&g_call, blob, blob_len, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* Only when it did not happen: a remedy named at the wrong moment is
	 * worse than none, because it teaches them the note means nothing.
	 * Said here at all because this is the moment they have both machines
	 * in front of them. */
	if (!v.registered) {
		say(
		        "note: this host and the approving host appear in each other's host-list "
		        "only when an address was given to the approval\n");
	}
	printf("host pubkey: ");
	print_hex(v.host.host_pubkey, sizeof(v.host.host_pubkey));
	printf("\ncreated:     ");
	print_timestamp(v.host.created_at);
	printf("\ncross-sign:  ");
	print_hex(v.host.cross_sign_sig, sizeof(v.host.cross_sign_sig));
	printf("\n");
	return 0;
}

static int do_cap_grant(const cli_opts_t *o) {
	if (!o->type || !o->to) {
		say("cap-grant requires --type TYPE --to HOST_PUBKEY_HEX "
		                 "[--duration SECONDS]\n");
		return 2;
	}
	fzn_rpc_capability_type_t type;
	if (parse_cap_type(o->type, &type) != 0) {
		say("--type must be one of: admin, host-manage, store, relay, send, peer-manage\n");
		return 2;
	}
	uint8_t grantee_pubkey[32];
	if (hex_decode(o->to, grantee_pubkey, sizeof(grantee_pubkey)) != 0) {
		say("--to must be exactly %d hex characters\n",
		        (int)(sizeof(grantee_pubkey) * 2));
		return 2;
	}
	unsigned long long duration = 0;
	if (o->duration && parse_count(o->duration, ULLONG_MAX, &duration) != 0) {
		say("--duration must be a number of seconds\n");
		return 2;
	}
	static fzn_rpc_cap_grant_resp_t v;
	const int rc = fzn_rpc_cap_grant(&g_call, type, grantee_pubkey, duration, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("capability chain blob (carry this to the grantee's cap-install):\n");
	print_hex(v.chain_blob, v.chain_blob_len);
	printf("\n");
	return 0;
}

static int do_cap_install(const cli_opts_t *o) {
	if (!o->type || !o->chain_blob) {
		say("cap-install requires --type TYPE --chain-blob HEX\n");
		return 2;
	}
	fzn_rpc_capability_type_t type;
	if (parse_cap_type(o->type, &type) != 0) {
		say("--type must be one of: admin, host-manage, store, relay, send, peer-manage\n");
		return 2;
	}
	static uint8_t blob[FZN_RPC_CAP_CHAIN_BLOB_LEN];
	size_t blob_len;
	if (hex_decode_var(o->chain_blob, blob, sizeof(blob), &blob_len) != 0) {
		say("--chain-blob is not valid hex or is too long\n");
		return 2;
	}
	const int rc = fzn_rpc_cap_install(&g_call, type, blob, blob_len);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("capability installed\n");
	return 0;
}

static int do_cap_granted(void) {
	static fzn_rpc_cap_granted_resp_t v;
	const int rc = fzn_rpc_cap_granted(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (v.count == 0) {
		printf("(this host has issued no capability grants)\n");
	}
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_cap_granted_entry_t *e = &v.entries[i];
		printf("%-12s ", fzn_rpc_capability_type_name(e->type));
		print_hex(e->grantee_pubkey, sizeof(e->grantee_pubkey));
		printf("  granted ");
		print_timestamp(e->granted_at);
		if (e->expires_at == FZN_RPC_CAP_NO_EXPIRY) {
			printf("  expires: never");
		} else {
			printf("  expires: ");
			print_timestamp(e->expires_at);
			/*
			 * SAID, not left as arithmetic. A timestamp in the
			 * past is the reader's job to notice otherwise, and
			 * the question this listing answers is which of these
			 * are still outstanding -- so a lapsed grant that
			 * looks exactly like a live one defeats it. The
			 * ncurses client has always distinguished the two;
			 * this did not.
			 */
			if (e->expires_at <= (uint64_t)time(NULL)) printf(" -- LAPSED");
		}
		/* Said only when true, and said as what this host KNOWS:
		 * a revocation another host issued and never propagated
		 * here cannot be seen from here. */
		if (e->revoked) printf("  REVOKED (as far as this host has heard)");
		printf("\n");
	}
	return 0;
}

static int do_cap_show(void) {
	static fzn_rpc_cap_list_resp_t v;
	const int rc = fzn_rpc_cap_list(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (v.count == 0) {
		printf("(no capabilities held)\n");
	}
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_cap_list_entry_t *e = &v.entries[i];
		/* REVOKED is its own state, not a flavour of INVALID: one
		 * means somebody took this away, the other means the chain
		 * does not check out, and an operator needs to know which. */
		const char *state = e->revoked ? "REVOKED" : (e->valid ? "valid" : "INVALID");
		printf("%-12s %-7s hops=%d", fzn_rpc_capability_type_name(e->type), state, e->hop_count);
		if (e->valid) {
			if (e->expires_at == FZN_RPC_CAP_NO_EXPIRY) {
				printf(" expires: never");
			} else {
				printf(" expires: ");
				print_timestamp(e->expires_at);
			}
		}
		printf("\n");
	}
	return 0;
}

/* THOSE IN CHARGE THAT ARE DEVICES: the estate's roots but a spare, which no device keeps
 * and which only takes out (sec 1870), and a machine's fallback key (sec 1939). How many,
 * whether this device acts as one, and the one's key where there is exactly one. -1 when
 * the node would not say. */
static int devices_in_charge(int *acting, char only[65]) {
	static fzn_rpc_roots_t roots;
	fzn_rpc_spare_t spares[32];
	size_t n_spares = 0, i, j;
	int count = 0;
	*acting = 0;
	only[0] = '\0';
	if (fzn_rpc_roots(&g_call, &roots) != FZN_RPC_OK || roots.more) return -1;
	if (fzn_rpc_spare_list(&g_call, spares, sizeof spares / sizeof spares[0], &n_spares) != FZN_RPC_OK) n_spares = 0;
	for (i = 0; i < roots.count; i++) {
		int spare = 0;
		for (j = 0; j < n_spares && j < sizeof spares / sizeof spares[0]; j++)
			spare = spare || strcasecmp(spares[j].key, roots.root[i].key) == 0;
		if (spare || roots.root[i].fallback) continue;
		if (roots.root[i].acting) *acting = 1;
		if (!count++) snprintf(only, 65, "%s", roots.root[i].key);
	}
	if (count != 1) only[0] = '\0';
	return count;
}

/* THIS DEVICE'S KEY, as another puts it in charge by: its host key. */
static int own_key(char hex[65]) {
	static fzn_rpc_status_resp_t v;
	if (fzn_rpc_status(&g_call, &v) != FZN_RPC_OK) return 0;
	fzn_hex_encode(v.has_host ? v.host_pubkey : v.user_pubkey, 32, hex);
	return 1;
}

/* THE ONLY ONE IN CHARGE GONE, and no device left that may take it out or let another in
 * (fuzzypickles' walk of the day something goes wrong, item 4): the way that works, said
 * where it is met -- tried to its end in live_alone b to d. */
static void say_way_with_backup(const char *lost) {
	char mine[65];
	if (!own_key(mine)) snprintf(mine, sizeof mine, "%s", "THIS_DEVICE_KEY");
	printf("it was the only device in charge: no device left can take it out for all of them, or put another in charge\n"
	       "with its backup there is a way: restore it on another device (restore --from FILE --value yes, on a node "
	       "nobody has used), there estate-root-add --key %s, and here host-found --host %s, as a device marked lost is heard "
	       "in nothing it does; once estate-show here lists this device as one acting, host-lost --host %s with no "
	       "--seconds (an earlier time would undo its putting this device in charge too) and host-gone --host %s here\n"
	       "without a backup it stays out only where it is marked lost: host-lost on each of your devices\n",
	       mine, lost, lost, lost);
}

/* ONE DEVICE IN CHARGE AND OTHERS THERE, said while one of them could still be put in charge. */
static void say_if_alone_in_charge(const char *other, const char *other_name) {
	int acting = 0;
	char only[65];
	if (!other[0] || devices_in_charge(&acting, only) != 1) return;
	if (acting)
		printf("only this device is in charge: were it lost, no other could take it out or let a new one in. "
		       "Put %s in charge too: estate-root-add --key %s\n",
		       other_name, other);
	else {
		char mine[65];
		if (!own_key(mine)) return;
		printf("only %.16s is in charge: were it lost, no other device could take it out or let a new one in. "
		       "Put this device in charge too, there: estate-root-add --key %s\n",
		       only, mine);
	}
}

/* THE FIRST SIBLING LINKED, for the line above: whom to put in charge. */
typedef struct {
	size_t n;
	char key[65];
	char name[FZN_RPC_PEER_NAME_MAX + 1];
} host_list_t;

static void host_line(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	cli_safe_t sn, sa;
	host_list_t *l = ctx;
	l->n++;
	if (!l->key[0] && e->valid && !e->unlinked && !e->out) {
		fzn_hex_encode(e->host_pubkey, sizeof e->host_pubkey, l->key);
		snprintf(l->name, sizeof l->name, "%s", cli_safe(e->name, &sn));
	}
	/* OUT of the estate, sec 1980: taken out, revoked or marked lost, whatever pairing stands. */
	printf("%-16s %-8s ", cli_safe(e->name, &sn),
	       e->out ? "out" : e->unlinked ? "unlinked" : e->valid ? "valid" : "INVALID");
	print_hex(e->host_pubkey, sizeof(e->host_pubkey));
	printf(" %s", cli_safe(e->address, &sa));
	/* WHETHER IT ANSWERS, sec 2198: `valid` of a machine silent for a week read as well. */
	if (!e->out && !e->unlinked) {
		char span[32];
		if (e->heard_s < 0) printf(" never answered");
		else if (e->heard_s < ANSWERS_S) printf(" answers");
		else printf(" no answer for %s", span_words((uint64_t)e->heard_s, span));
	}
	printf("\n");
}

/* THIS DEVICE'S OWN ALARM THAT IT IS OUT, sec 2034: its text, where it stands. */
typedef struct {
	char host[17];
	char text[257];
} self_out_t;

static void self_out_seen(void *ctx, const fzn_rpc_alarm_t *a) {
	self_out_t *o = ctx;
	if (!strcmp(a->subject, "fzn.trust.self") && !strcmp(a->host, o->host) && strcmp(a->level, "clear") != 0)
		snprintf(o->text, sizeof o->text, "%s", a->text);
}

static int do_host_list(void) {
	/* EVERY SIBLING, however many (sec 1825). */
	static host_list_t l;
	memset(&l, 0, sizeof l);
	const int rc = fzn_rpc_siblings_each(&g_call, host_line, &l);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (l.n == 0) printf("(no siblings registered)\n");
	/* TAKEN OUT AND TOLD SO, sec 2034: the others are listed as this device last had them, valid,
	 * and would be read as standing. */
	{
		char mine[65];
		self_out_t o;
		memset(&o, 0, sizeof o);
		if (own_key(mine)) {
			snprintf(o.host, sizeof o.host, "%.16s", mine);
			if (fzn_rpc_alarm_list(&g_call, self_out_seen, &o) == FZN_RPC_OK && o.text[0]) {
				cli_safe_t st;
				printf("this device is out: %s\n", cli_safe(o.text, &st));
				return 0;
			}
		}
	}
	say_if_alone_in_charge(l.key, l.name);
	return 0;
}

static int do_host_address(const cli_opts_t *o) {
	if (!o->name || !o->address) {
		say("host-address requires --name NAME and --address ADDR:PORT\n");
		return 2;
	}
	if (!length_in(o->name, 1, FZN_RPC_PEER_NAME_MAX) || !length_in(o->address, 1, FZN_RPC_PEER_ADDRESS_MAX)) {
		say("name or address is empty or too long\n");
		return 1;
	}
	const int rc = fzn_rpc_sibling_set_address(&g_call, o->name, strlen(o->name), o->address,
	                                            strlen(o->address));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* Says what it is FOR rather than that it worked. Somebody running this
	 * is recovering from a peer that pings and never answers, and the next
	 * thing they need to know is that the far side has its own copy to
	 * correct. */
	printf("address updated. The sibling holds its own registry: if it has this "
	        "host at the wrong address too, correct it there as well.\n");
	return 0;
}

/* UNLINKED, sec 1606: on every host of the user's (`estate`), the one a
 * person is offered, or on this host alone (sec 1595). */
static int do_host_unlink(const cli_opts_t *o, const char *cmd, int estate) {
	if (!o->name) {
		say("%s requires --name NAME\n", cmd);
		return 2;
	}
	if (!length_in(o->name, 1, FZN_RPC_PEER_NAME_MAX)) {
		say("name is empty or too long\n");
		return 1;
	}
	const int rc = estate ? fzn_rpc_sibling_remove_estate(&g_call, o->name, strlen(o->name))
	                      : fzn_rpc_sibling_remove(&g_call, o->name, strlen(o->name));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* What it did and what it did not, since the second is the part a
	 * person with a lost phone most needs (fuzzypickles sec 159). */
	if (estate)
		printf("unlinked: none of your hosts sends it anything more, each from when it "
		        "hears. It is not revoked: it can still ask for what its grants allow.\n");
	else
		printf("unlinked from this host: it is sent nothing more from here. It is not "
		        "revoked, and your other hosts still send to it.\n");
	return 0;
}

/* AN UNLINKED HOST LINKED AGAIN, sec 1595, everywhere or here (sec 1606). */
static int do_host_link(const cli_opts_t *o, const char *cmd, int estate) {
	if (!o->name) {
		say("%s requires --name NAME\n", cmd);
		return 2;
	}
	if (!length_in(o->name, 1, FZN_RPC_PEER_NAME_MAX)) {
		say("name is empty or too long\n");
		return 1;
	}
	const int rc = estate ? fzn_rpc_sibling_relink_estate(&g_call, o->name, strlen(o->name))
	                      : fzn_rpc_sibling_relink(&g_call, o->name, strlen(o->name));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(estate ? "linked again: your hosts send to it from their next round.\n"
	              : "linked again here: this host sends to it from its next round.\n");
	return 0;
}

static int do_contact_card_show(const cli_opts_t *o) {
	const char *display_name = o->name ? o->name : "";
	if (strlen(display_name) > FZN_RPC_PEER_NAME_MAX) {
		say("invalid display name\n");
		return 1;
	}
	static fzn_rpc_card_show_resp_t v;
	const int rc = fzn_rpc_card_show(&g_call, display_name, strlen(display_name), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	print_blob("contact card", v.card_blob, v.card_blob_len, 1);
	return 0;
}

/* THE KEY OF THE GROUP NAMED, for the picture commands. */
static int picture_group(const cli_opts_t *o, const char *cmd, uint8_t key[32]) {
	cli_opts_t which = *o;
	which.to = NULL;
	which.to_group = o->group;
	return conversation_key(&which, cmd, key);
}

/* A PERSON'S PICTURE, sec 2225, or a group's, sec 2265. */
static int do_picture_set(const cli_opts_t *o, int grouped) {
	static uint8_t bytes[FZN_RPC_PICTURE_MAX + 1];
	uint8_t group[32];
	if (!o->file || (grouped && !o->group)) {
		say(grouped ? "group-picture-set requires --group NAME --file PATH\n" : "picture-set requires --file PATH\n");
		return 2;
	}
	const int bad = grouped ? picture_group(o, "group-picture-set", group) : 0;
	if (bad) return bad;
	FILE *f = fopen(o->file, "rb");
	if (!f) {
		say("cannot read %s\n", o->file);
		return 1;
	}
	const size_t len = fread(bytes, 1, sizeof bytes, f);
	const int failed = ferror(f);
	fclose(f);
	if (failed) {
		say("cannot read %s\n", o->file);
		return 1;
	}
	const int rc = grouped ? fzn_rpc_group_picture_set(&g_call, group, bytes, len) : fzn_rpc_picture_set(&g_call, bytes, len);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(grouped ? "the group's picture is set, for everyone in it\n"
	               : "your picture is set, on all your devices and for your contacts\n");
	return 0;
}

static int do_picture_clear(const cli_opts_t *o, int grouped) {
	uint8_t group[32];
	if (grouped && !o->group) {
		say("group-picture-clear requires --group NAME\n");
		return 2;
	}
	const int bad = grouped ? picture_group(o, "group-picture-clear", group) : 0;
	if (bad) return bad;
	const int rc = grouped ? fzn_rpc_group_picture_clear(&g_call, group) : fzn_rpc_picture_clear(&g_call);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(grouped ? "the group has no picture now\n" : "you have no picture now\n");
	return 0;
}

static int do_picture_get(const cli_opts_t *o) {
	static uint8_t bytes[FZN_RPC_PICTURE_MAX];
	uint8_t key[32] = {0};
	size_t len = 0;
	if (!o->out || (o->name && o->group)) {
		say("picture-get requires --out PATH, and takes --name NAME or --group NAME\n");
		return 2;
	}
	if (o->group) {
		const int bad = picture_group(o, "picture-get", key);
		if (bad) return bad;
	}
	if (o->name) {
		cli_opts_t who = *o;
		who.to = o->name;
		who.to_group = NULL;
		const int bad = conversation_key(&who, "picture-get", key);
		if (bad) return bad;
	}
	const int rc = fzn_rpc_picture_get(&g_call, key, bytes, sizeof bytes, &len);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	if (!len) {
		if (o->name || o->group) printf("%s has no picture\n", cli_safe(o->name ? o->name : o->group, &n));
		else printf("you have no picture\n");
		return 1;
	}
	FILE *out = fopen(o->out, "wb");
	const int wrote = out && fwrite(bytes, 1, len, out) == len;
	if ((out && fclose(out) != 0) || !wrote) {
		say("cannot write %s\n", o->out);
		return 1;
	}
	printf("wrote %zu bytes to %s\n", len, o->out);
	return 0;
}

/* A LINE EACH: whose, its size, the picture's hash and the contact's key, or
 * the group's id. */
static int do_picture_list(void) {
	static const uint8_t own[32];
	static fzn_rpc_picture_row_t *rows;
	static size_t room;
	size_t count = 0, shown = 0;
	int rc;
	while ((rc = fzn_rpc_picture_list(&g_call, rows, room, &count)) == FZN_RPC_OK && count > room) {
		fzn_rpc_picture_row_t *grown = realloc(rows, count * sizeof *rows);
		if (!grown) {
			say("no memory for %zu pictures\n", count);
			return 1;
		}
		rows = grown;
		room = count;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	static fzn_rpc_peer_list_resp_t peers;
	if ((rc = fzn_rpc_peer_list(&g_call, &peers)) != FZN_RPC_OK) return call_failed(rc);
	static fzn_rpc_group_list_resp_t groups;
	if ((rc = fzn_rpc_group_list(&g_call, &groups)) != FZN_RPC_OK) return call_failed(rc);
	for (size_t k = 0; k < count; k++) {
		const int mine = memcmp(rows[k].key, own, 32) == 0;
		const char *name = NULL;
		if (!rows[k].len) continue;
		for (size_t i = 0; !mine && !name && i < peers.count; i++)
			if (memcmp(peers.entries[i].root_pubkey, rows[k].key, 32) == 0) name = peers.entries[i].name;
		for (size_t i = 0; !mine && !name && i < groups.count; i++)
			if (memcmp(groups.entries[i].chat_id, rows[k].key, 32) == 0) name = groups.entries[i].name;
		cli_safe_t n;
		printf("%-16s %6u bytes  hash=", mine ? "(you)" : name ? cli_safe(name, &n) : "-", (unsigned)rows[k].len);
		print_hex(rows[k].hash, 32);
		if (!mine) {
			printf("  key=");
			print_hex(rows[k].key, 32);
		}
		printf("\n");
		shown++;
	}
	if (!shown) printf("(nobody has a picture here)\n");
	return 0;
}

/* name-set and name-list, sec 2267. */
static int do_name_set(const char *name) {
	if (!name) {
		say("name-set requires --name NAME\n");
		return 2;
	}
	const int rc = fzn_rpc_name_set(&g_call, name, strlen(name));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(*name ? "you are called that now, for everybody in a group with you\n" : "you call yourself nothing now\n");
	return 0;
}

static int do_name_list(void) {
	static const uint8_t own[32];
	static fzn_rpc_name_row_t *rows;
	static size_t room;
	size_t count = 0;
	int rc;
	while ((rc = fzn_rpc_name_list(&g_call, rows, room, &count)) == FZN_RPC_OK && count > room) {
		fzn_rpc_name_row_t *grown = realloc(rows, count * sizeof *rows);
		if (!grown) {
			say("no memory for %zu names\n", count);
			return 1;
		}
		rows = grown;
		room = count;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (size_t k = 0; k < count; k++) {
		cli_safe_t n;
		printf("%-32s  ", cli_safe(rows[k].name, &n));
		if (memcmp(rows[k].key, own, 32) == 0) printf("(you)");
		else {
			printf("key=");
			print_hex(rows[k].key, 32);
		}
		printf("\n");
	}
	if (!count) printf("(nobody calls themselves anything here)\n");
	return 0;
}

/* A GROUP JOINED BY A CODE, sec 2270. */
static int do_group_code(const cli_opts_t *o) {
	static fzn_rpc_group_code_t code;
	uint8_t group[32];
	char *end = NULL;
	const long days = o->duration ? strtol(o->duration, &end, 10) : 0;
	if (!o->group) {
		say("group-code requires --group NAME\n");
		return 2;
	}
	if (o->duration && (!end || *end || days < 1 || days > 90)) {
		say("group-code --duration takes a number of days, 1 to 90\n");
		return 2;
	}
	const int bad = picture_group(o, "group-code", group);
	if (bad) return bad;
	int rc = fzn_rpc_group_code(&g_call, group, (unsigned)days, &code);
	if (rc == FZN_RPC_OK && !code.text[0]) rc = fzn_rpc_group_code(&g_call, group, 7u, &code);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	char until[32] = "";
	const time_t at = (time_t)code.expires_at;
	struct tm tm;
	if (localtime_r(&at, &tm)) strftime(until, sizeof until, "%Y-%m-%d %H:%M", &tm);
	printf("%s\n", code.text);
	printf("good until %s, while this device is on; %u came in by it. Whoever has it can come in.\n", until, code.used);
	return 0;
}

static int do_group_code_end(const cli_opts_t *o) {
	uint8_t group[32];
	if (!o->group) {
		say("group-code-end requires --group NAME\n");
		return 2;
	}
	const int bad = picture_group(o, "group-code-end", group);
	if (bad) return bad;
	const int rc = fzn_rpc_group_code_end(&g_call, group);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("nobody more comes in by the code\n");
	return 0;
}

static void join_print(const fzn_rpc_group_join_t *j) {
	static const char *const how[] = {"not asked", "asking", "let in, and on its way", "refused", "you are in it", "the code has run out"};
	cli_safe_t name, by, why;
	printf("%s  by %s  %s%s%s\n  id ", cli_safe(j->name[0] ? j->name : "(no name)", &name), cli_safe(j->by[0] ? j->by : "(no name)", &by),
	       j->state < sizeof how / sizeof how[0] ? how[j->state] : "?", j->why[0] ? ": " : "", cli_safe(j->why, &why));
	print_hex(j->group, 32);
	printf("  key ");
	print_hex(j->owner, 32);
	printf("\n");
}

static int do_group_join(const cli_opts_t *o, int ask) {
	static fzn_rpc_group_join_t j;
	const char *self = o->propose_name ? o->propose_name : "";
	if (!o->code) {
		say(ask ? "group-join requires --code FZG1:...\n" : "group-join-check requires --code FZG1:...\n");
		return 2;
	}
	if (self[0] && name_refused(self, 0)) return 1;
	const int rc = fzn_rpc_group_join(&g_call, o->code, strlen(o->code), ask, self, strlen(self), &j);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	join_print(&j);
	return 0;
}

static int do_group_join_list(void) {
	static fzn_rpc_group_join_t *rows;
	static size_t room;
	size_t count = 0;
	int rc;
	while ((rc = fzn_rpc_group_join_list(&g_call, rows, room, &count)) == FZN_RPC_OK && count > room) {
		fzn_rpc_group_join_t *grown = realloc(rows, count * sizeof *rows);
		if (!grown) {
			say("no memory for %zu groups\n", count);
			return 1;
		}
		rows = grown;
		room = count;
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (size_t k = 0; k < count; k++) join_print(&rows[k]);
	if (!count) printf("(no group is asked to join)\n");
	return 0;
}

static int do_group_join_end(const cli_opts_t *o) {
	uint8_t group[32];
	if (!o->group || strlen(o->group) != 64 || fzn_hex_decode(o->group, group, sizeof group) != 0) {
		say("group-join-end requires --group ID, 64 hex digits, as group-join-list prints it\n");
		return 2;
	}
	const int rc = fzn_rpc_group_join_end(&g_call, group);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("not asked any more\n");
	return 0;
}

/* group-ask-contact, sec 2266: a member who is no contact, by key. */
static int do_group_ask_contact(const cli_opts_t *o) {
	uint8_t group[32], key[32];
	if (!o->group || !o->peer || !o->name) {
		say("group-ask-contact requires --group NAME --peer KEY --name LOCAL_NAME\n");
		return 2;
	}
	if (strlen(o->peer) != 64 || fzn_hex_decode(o->peer, key, sizeof key) != 0) {
		say("--peer is the member's key, 64 hex digits, as group-show prints it\n");
		return 2;
	}
	if (name_refused(o->name, 0)) return 1;
	const int bad = picture_group(o, "group-ask-contact", group);
	if (bad) return bad;
	const char *self = o->propose_name ? o->propose_name : "";
	const int rc = fzn_rpc_member_ask(&g_call, group, key, o->name, strlen(o->name), self, strlen(self));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	printf("%s is asked to be a contact, and answers from their requests\n", cli_safe(o->name, &n));
	return 0;
}

/* ONE CONTACT INTRODUCED TO ANOTHER, sec 2284: a line that says who --peer is. */
static int do_message_introduce(const cli_opts_t *o) {
	cli_opts_t who = *o;
	uint8_t key[32];
	char out[FZN_MESSAGE_TEXT_MAX + 1];
	static fzn_rpc_peer_list_resp_t peers;
	if (!o->to || o->to_group || !o->peer) {
		say("message-introduce requires --to NAME and --peer NAME, each a contact of yours\n");
		return 2;
	}
	who.to = o->peer;
	int rc = conversation_key(&who, "message-introduce", key);
	if (rc) return rc;
	rc = peer_list_active(&g_call, &peers);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	const fzn_rpc_peer_list_entry_t *e = NULL;
	for (size_t i = 0; i < peers.count && !e; i++)
		if (memcmp(peers.entries[i].root_pubkey, key, 32) == 0) e = &peers.entries[i];
	if (!e) {
		say("--peer is no contact of yours\n");
		return 1;
	}
	if ((strlen(o->to) == e->name_len && memcmp(o->to, e->name, e->name_len) == 0)) {
		say("--to and --peer are the same contact\n");
		return 1;
	}
	const size_t n = fzn_message_person_write(key, e->name, e->name_len, out, sizeof out);
	if (!n) {
		say("that contact's name cannot be sent: rename them first\n");
		return 1;
	}
	return line_sent(o, out, n);
}

/* SOMEBODY A CONTACT INTRODUCED, asked to be one: by the line that says so. */
static int do_contact_meet(const cli_opts_t *o) {
	static fzn_rpc_inbox_entry_t page[32];
	fzn_rpc_lines_place_t place;
	const fzn_rpc_inbox_entry_t *line = NULL;
	uint8_t by[32], id[16], root[32];
	const char *theirs = NULL;
	size_t theirs_len = 0;
	if (!o->to || o->to_group || !o->id || strlen(o->id) != 32 || hex_decode(o->id, id, sizeof id) != 0) {
		say("contact-meet requires --to NAME, who introduced them, and --id HEX, the line that says so, as inbox --ids prints it\n");
		return 2;
	}
	int rc = conversation_key(o, "contact-meet", by);
	if (rc) return rc;
	if (o->name && name_refused(o->name, 0)) return 1;
	memset(&place, 0, sizeof place);
	for (int more = 1; more && !line;) {
		size_t count = 0;
		rc = fzn_rpc_inbox_lines_after(&g_call, o->to, strlen(o->to), &place, page, sizeof page / sizeof *page, &count, &more);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (!count) break;
		for (size_t i = 0; i < count && !line; i++)
			if (memcmp(page[i].commitment, id, sizeof id) == 0) line = &page[i];
	}
	if (!line || line->outgoing || !fzn_message_person_parse(line->text, line->text_len, root, &theirs, &theirs_len)) {
		say("no line of theirs by that id introduces anybody\n");
		return 1;
	}
	char name[FZN_RPC_PEER_NAME_MAX + 1];
	snprintf(name, sizeof name, "%.*s", (int)(theirs_len < sizeof name ? theirs_len : sizeof name - 1), theirs);
	const char *called = o->name ? o->name : name, *self = o->propose_name ? o->propose_name : "";
	rc = fzn_rpc_meet_ask(&g_call, by, id, root, called, strlen(called), self, strlen(self));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	cli_safe_t n;
	printf("%s is asked to be a contact, and answers from their requests\n", cli_safe(called, &n));
	return 0;
}

static int do_peer_request(const cli_opts_t *o) {
	if (!o->card) {
		say("peer-request requires --card FZC1:... or --card HEX\n");
		return 2;
	}
	if (!o->name) {
		say("peer-request requires --name LOCAL_NAME\n");
		return 2;
	}
	uint8_t card[FZN_RPC_CONTACT_CARD_BLOB_LEN];
	size_t card_len;
	/* A fuzznet card's own text, `FZC1:` and base32, as a node and
	 * the Qt client show it (sec 617): the bytes are the text. */
	if (o->card && strncmp(o->card, "FZC1:", 5) == 0 && strlen(o->card) <= sizeof(card)) {
		card_len = strlen(o->card);
		memcpy(card, o->card, card_len);
	} else if (fzn_hex_decode_var(o->card, card, sizeof(card), &card_len) != 0) {
		say("--card is neither a card's FZC1: text nor its hex, or is too long\n");
		return 2;
	}
	const char *proposed = o->propose_name ? o->propose_name : "";
	if (card_len == 0 || !length_in(o->name, 1, FZN_RPC_PEER_NAME_MAX) ||
	    strlen(proposed) > FZN_RPC_PEER_NAME_MAX) {
		say("invalid card, name, or proposed name\n");
		return 1;
	}
	if (name_refused(o->name, 0)) return 1;
	static fzn_rpc_peer_request_send_resp_t v;
	const int rc = fzn_rpc_peer_request_send(&g_call, card, card_len, o->name, strlen(o->name), proposed,
	                                          strlen(proposed), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("added locally and pairing request sent to host pubkey: ");
	print_hex(v.target_host_pubkey, sizeof(v.target_host_pubkey));
	printf("\n");
	return 0;
}

static int do_peer_request_list(void) {
	static fzn_rpc_peer_request_list_resp_t v;
	const int rc = fzn_rpc_peer_request_list(&g_call, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (v.count == 0) {
		printf("(no pending pairing requests)\n");
	}
	for (size_t i = 0; i < v.count; i++) {
		const fzn_rpc_pending_request_entry_t *e = &v.entries[i];
		print_hex(e->requester_host_pubkey, sizeof(e->requester_host_pubkey));
		/* A STRANGER wrote both: this is an unauthenticated request. */
		cli_safe_t pn, pa;
		printf(" proposed-name=%-16s address=%-22s received: ",
		       cli_safe(e->proposed_display_name, &pn), cli_safe(e->address, &pa));
		print_timestamp(e->received_at);
		/* NOT YET SHOWN TO BE THE ASKER'S DEVICE, sec 2009: said, as the GUI says it. */
		if (e->on_word) printf(" (device not yet shown to be theirs)");
		if (e->knows) printf(" (they say you are contacts already; nothing here shows it)");
		/* WHO THEY MAY BE, sec 2266; a node that cannot say says nothing. */
		fzn_rpc_group_with_t *with = NULL;
		size_t n_with = 0;
		if (fzn_rpc_groups_with(&g_call, e->requester_host_pubkey, &with, &n_with) == FZN_RPC_OK)
			for (size_t k = 0; k < n_with; k++) {
				cli_safe_t gn;
				printf("%s%s", k ? ", " : " in your group ", cli_safe(with[k].name, &gn));
			}
		free(with);
		/* AND WHO INTRODUCED THEM, sec 2284, by this user's name for them. */
		uint8_t by[32];
		int is = 0;
		if (fzn_rpc_meet_by(&g_call, e->requester_host_pubkey, by, &is) == FZN_RPC_OK && is) {
			static fzn_rpc_peer_list_resp_t peers;
			const char *who = NULL;
			if (peer_list_active(&g_call, &peers) == FZN_RPC_OK)
				for (size_t k = 0; k < peers.count && !who; k++)
					if (memcmp(peers.entries[k].root_pubkey, by, 32) == 0) who = peers.entries[k].name;
			cli_safe_t wn;
			printf(" introduced by %s", who ? cli_safe(who, &wn) : "somebody who is no contact any more");
		}
		printf("\n");
	}
	return 0;
}

/* A PENDING REQUEST BY WHAT peer-request-list PRINTS, sec 1983: the
 * requester's key, 64 hex, or the name it proposed, where one request alone
 * proposes it. A stranger wrote that name, so two may; then the key. */
static int request_named(const char *cmd, const char *given, uint8_t key[32]) {
	cli_safe_t n;
	if (strlen(given) == 64 && hex_decode(given, key, 32) == 0) return 1;
	static fzn_rpc_peer_request_list_resp_t v;
	const int rc = fzn_rpc_peer_request_list(&g_call, &v);
	if (rc != FZN_RPC_OK) {
		(void)call_failed(rc);
		return 0;
	}
	size_t found = 0;
	for (size_t i = 0; i < v.count; i++)
		if (v.entries[i].proposed_display_name_len == strlen(given) &&
		    memcmp(v.entries[i].proposed_display_name, given, strlen(given)) == 0 && !found++)
			memcpy(key, v.entries[i].requester_host_pubkey, 32);
	if (found == 1) return 1;
	if (found)
		say("%s: %zu requests propose the name %s: give the key peer-request-list prints first\n", cmd, found,
		    cli_safe(given, &n));
	else
		say("%s: no pending request is from %s (peer-request-list lists them, each by key and the name it "
		    "proposes)\n", cmd, cli_safe(given, &n));
	return 0;
}

static int do_peer_request_approve(const cli_opts_t *o) {
	if (!o->host || !o->name) {
		say("peer-request-approve requires --host KEY|NAME --name LOCAL_NAME\n");
		return 2;
	}
	uint8_t host_pubkey[32];
	if (!request_named("peer-request-approve", o->host, host_pubkey)) return 1;
	if (!length_in(o->name, 1, FZN_RPC_PEER_NAME_MAX)) {
		say("invalid name\n");
		return 1;
	}
	if (name_refused(o->name, 0)) return 1;
	static fzn_rpc_peer_request_approve_resp_t v;
	const int rc = fzn_rpc_peer_request_approve(&g_call, host_pubkey, o->name, strlen(o->name), &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("approved, peer added, host pubkey: ");
	print_hex(v.host_pubkey, sizeof(v.host_pubkey));
	printf("\n");
	return 0;
}

static int do_peer_request_reject(const cli_opts_t *o) {
	if (!o->host) {
		say("peer-request-reject requires --host KEY|NAME\n");
		return 2;
	}
	uint8_t host_pubkey[32];
	if (!request_named("peer-request-reject", o->host, host_pubkey)) return 1;
	const int rc = fzn_rpc_peer_request_reject(&g_call, host_pubkey);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("rejected\n");
	return 0;
}

/* A whole host, by its key: a node revokes a host and not a capability of it,
 * and the vote reaches the user's other hosts by itself. */
static int do_host_revoke(const cli_opts_t *o, int undo) {
	uint8_t key[32];
	if (!host_named(undo ? "host-unrevoke" : "host-revoke", o->host, key)) return 1;
	if (undo) {
		const int rc = fzn_rpc_host_unrevoke(&g_call, key);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("revocation withdrawn\n");
		return 0;
	}
	static fzn_rpc_host_revoke_resp_t v;
	const int rc = fzn_rpc_host_revoke(&g_call, key, &v);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf(v.already ? "already revoked\n" : "revoked\n");
	if (v.keeps_nothing) printf("nothing it did is kept\n");
	return 0;
}

/* A DEVICE LOST OR STOLEN, sec 1831: marked on this one, or found. What it
 * answers names what is left to do, as the mark goes nowhere else. */
static int do_host_lost(const cli_opts_t *o, int found) {
	uint8_t key[32];
	char hex[65];
	uint64_t ago = 0;
	fzn_rpc_lost_told_t told;
	const int nothing = o->value && strcmp(o->value, "none") == 0;
	if (!host_named(found ? "host-found" : "host-lost", o->host, key)) return 1;
	if ((o->value && !nothing) || (o->value && o->seconds) || (found && (o->value || o->seconds))
	    || (o->seconds && (!u64_arg(o->seconds, &ago) || !ago || ago >= (uint64_t)time(NULL)))) {
		say("%s\n", found ? "host-found takes --host MACHINE alone"
		                  : "host-lost takes --seconds N, how long it has been out of your hands, or --value none");
		return 2;
	}
	fzn_hex_encode(key, sizeof key, hex);
	const int rc = found ? fzn_rpc_lost_found(&g_call, hex, &told)
	                     : fzn_rpc_lost_mark(&g_call, hex, ago ? (uint64_t)time(NULL) - ago : 0, nothing, &told);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (found) {
		printf("found: %zu key(s) no longer marked lost on this device\n", told.marked);
		return 0;
	}
	printf("marked lost on this device: %zu key(s)\n", told.marked);
	if (told.left) printf("%zu key(s) of that machine were not marked\n", told.left);
	if (told.removals)
		printf("%zu root(s) it removed before that time stay removed: --seconds with more undoes it\n", told.removals);
	if (!told.roots) {
		/* NOBODY IN CHARGE IS LEFT: host-gone could only be refused here, as anywhere. */
		printf("no device in charge stands on this device now\n");
		say_way_with_backup(hex);
		return 0;
	}
	printf("%zu in charge stand here%s\n", told.roots, told.acting ? ", this device one of them" : "");
	if (told.acting) printf("do the same on each of your other devices, or host-gone --host %s here for all of them\n", hex);
	else
		printf("do the same on each of your other devices, or host-gone --host %s on one in charge for all of them: "
		       "this device is not in charge\n",
		       hex);
	return 0;
}

/* EVERYTHING HERE HANDED TO ANOTHER DEVICE IN CHARGE before this key goes, sec 2035: the
 * way out of a restore whose original may still run. Taken out first, this device's
 * contacts and lines went with it, once in two; asked here as a machine leaving asks
 * (sec 1883), each thing the other lacks offered it, until it lacks nothing. */
/* ONLY FILES LACKING: what the other fetches only when asked there (sec 1883's `list apart`),
 * which nothing on this device can ask of it. */
static int files_alone(const fzn_rpc_apart_t *a) {
	for (size_t i = 0; i < a->kind_count; i++)
		if (strcmp(a->kinds[i].what, "files") != 0 && strcmp(a->kinds[i].what, "files' keys") != 0) return 0;
	return a->kind_count > 0;
}

static int do_host_hand_over(const cli_opts_t *o) {
	static fzn_rpc_apart_t a;
	uint8_t key[32];
	char hex[65], mine[65];
	size_t last = (size_t)-1, files_looks = 0;
	if (!host_named("host-hand-over", o->host, key)) return 1;
	fzn_hex_encode(key, sizeof key, hex);
	if (!own_key(mine)) snprintf(mine, sizeof mine, "%s", "THIS_DEVICE_KEY");
	if (strcmp(mine, hex) == 0) {
		say("host-hand-over: that is this device; name the one that is to hold everything\n");
		return 2;
	}
	for (time_t moved = time(NULL);;) {
		int rc = fzn_rpc_apart_ask(&g_call, hex);
		/* ANOTHER IS ASKED ABOUT from another window: this waits, minutes of handing over behind it. */
		if (rc != FZN_RPC_OK && fzn_rpc_apart_waits(&g_call) && time(NULL) - moved <= 300) {
			nanosleep(&(struct timespec){ 2, 0 }, NULL);
			continue;
		}
		if (rc != FZN_RPC_OK) return call_failed(rc);
		do {
			nanosleep(&(struct timespec){ 0, 300000000 }, NULL);
			if ((rc = fzn_rpc_apart_of(&g_call, hex, &a)) != FZN_RPC_OK) return call_failed(rc);
		} while (a.state == FZN_RPC_APART_ASKING && time(NULL) - moved <= 300);
		if (a.state == FZN_RPC_APART_ALL) break;
		if (a.state == FZN_RPC_APART_FAILED) {
			say("%s\n", a.why);
			if (strstr(a.why, "not one in charge")) say("put it in charge first: estate-root-add --key %s\n", hex);
			return 1;
		}
		if (a.state == FZN_RPC_APART_LACKING && a.lacking != last) {
			say("it still lacks %zu thing(s) of yours that are here; they are being handed to it:\n", a.lacking);
			for (size_t i = 0; i < a.kind_count; i++) say("  %zu %s\n", a.kinds[i].count, a.kinds[i].what);
			last = a.lacking;
			moved = time(NULL);
		}
		/* FILES ALONE, the same three looks running: the rest is there, and these do not come. */
		files_looks = a.state == FZN_RPC_APART_LACKING && files_alone(&a) ? files_looks + 1 : 0;
		if (files_looks >= 3) {
			size_t files = 0;
			for (size_t i = 0; i < a.kind_count; i++)
				if (strcmp(a.kinds[i].what, "files") == 0) files = a.kinds[i].count;
			say("it holds every contact, line and note of yours that is here, and not %zu file(s) this device alone "
			    "holds, which it does not fetch from here by itself: copy them off this device first, or take this key "
			    "out knowing they go with it -- host-gone --host %s on it\n",
			    files ? files : a.lacking, mine);
			return 1;
		}
		/* NOTHING NEW in five minutes: what is left does not come by itself. */
		if (time(NULL) - moved > 300) {
			say("it has not changed in five minutes: do not take this key out yet. Look at what is named above, "
			    "and try again\n");
			return 1;
		}
		nanosleep(&(struct timespec){ 3, 0 }, NULL);
	}
	printf("it holds everything of yours that is here: %zu thing(s)\n", a.asked);
	printf("now take this key out there: host-gone --host %s on it (the device the backup was of goes with it); then "
	       "reset this device (identity-reset) and join it again with a code from it\n",
	       mine);
	return 0;
}

/* ONE THAT WILL NOT TURN UP, out for every device of this user's: sec 1869. */
static int do_host_gone(const cli_opts_t *o) {
	uint8_t key[32];
	size_t voted = 0, refused = 0, waiting = 0, wants = 0;
	if (!host_named("host-gone", o->host, key)) return 1;
	const int rc = fzn_rpc_machine_revoke_waiting(&g_call, key, &voted, &refused, &waiting, &wants);
	if (rc != FZN_RPC_OK) {
		int acting = 0;
		char only[65], hex[65];
		(void)call_failed(rc);
		/* REFUSED FOR WANT OF STANDING: where it can be done instead, or how. */
		const int in_charge = devices_in_charge(&acting, only);
		fzn_hex_encode(key, sizeof key, hex);
		if (in_charge == 0) say_way_with_backup(hex);
		else if (in_charge > 0 && !acting)
			printf("this device is not in charge: host-gone --host %s on one that is takes it out for all of them\n", hex);
		return 1;
	}
	/* VOTED OUT AND IN CHARGE STILL, sec 2026: out once enough of those in charge say so. */
	if (waiting) {
		char hex[65];
		fzn_hex_encode(key, sizeof key, hex);
		printf("voted out, and still in charge: %zu key(s) of that machine wait for %zu more of your devices in charge "
		       "to take it out too -- host-gone --host %s on %s, each of which is told\n",
		       waiting, wants ? wants : (size_t)1, hex, wants > 1 ? "as many others of them" : "another of them");
	}
	if (voted) printf("taken out for all your devices: %zu key(s) of that machine\n", voted);
	if (refused) printf("%zu key(s) of it could not be: ask again\n", refused);
	return refused || waiting ? 1 : 0;
}

/* AN APP THAT USES THIS HOST AND HOLDS NOTHING, sec 1928. */
static int do_client_add(const cli_opts_t *o) {
	char list[4096], card[1024];
	size_t len;
	FILE *f;
	if (!o->code || !o->file) {
		say("client-add requires --code PREKEY (the app's prekey record) and --file LIST (the list beside it)\n");
		return 2;
	}
	if (!(f = fopen(o->file, "r"))) {
		say("client-add: %s would not open: %s\n", o->file, strerror(errno));
		return 1;
	}
	len = fread(list, 1, sizeof list, f);
	fclose(f);
	if (len == sizeof list) {
		say("client-add: %s is longer than any list\n", o->file);
		return 1;
	}
	const int rc = fzn_rpc_client_add(&g_call, o->code, list, len, card, sizeof card);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("%s\n", card);
	return 0;
}

static int do_client_list(void) {
	static fzn_rpc_client_t *rows;
	static size_t room;
	size_t n = 0;
	int rc;
	EVERY_ROW(rc, rows, room, n, fzn_rpc_client_list(&g_call, rows, room, &n));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (size_t i = 0; i < n; i++)
		printf("%s %s\n", rows[i].key, rows[i].list);
	if (!n) printf("no app uses this host\n");
	return 0;
}

static int do_client_remove(const cli_opts_t *o) {
	/* AN APP is no machine: its key as client-list prints it (sec 2055). */
	if (!o->host || strlen(o->host) != 64) {
		say("client-remove requires --host KEY, the app's key as client-list prints it\n");
		return 2;
	}
	const int rc = fzn_rpc_client_remove(&g_call, o->host);
	return rc != FZN_RPC_OK ? call_failed(rc) : 0;
}

/* A PERSON'S BUTTON, sec 1931. */
static int do_halt(int on) {
	size_t wants = 0;
	const int rc = fzn_rpc_halt_wants(&g_call, on, &wants);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* SIGNED, AND NOT YET SO, sec 2034: "halted" was said where k wanted more. */
	if (wants) {
		printf(on ? "not halted yet: it takes %zu more of your devices in charge. Run estate-halt on another of them "
		            "too; until then nothing is halted\n"
		          : "the halt stands until %zu more of the devices that pressed it take it back: run estate-halt-end "
		            "there too\n",
		       wants);
		return 1;
	}
	printf(on ? "halted: nobody has a say in who is in charge until two of your devices, or one and the spare, take the lost one out\n"
	          : "the halt is taken back\n");
	return 0;
}

static int do_halted(void) {
	char by[65];
	int halted = 0;
	const int rc = fzn_rpc_halted(&g_call, &halted, by);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (halted) printf("halted by %s\n", by);
	else printf("not halted\n");
	return 0;
}

/* HOW MANY IN CHARGE A CHANGE TAKES, sec 1937, asked or set. */
static int do_trusted_k(const cli_opts_t *o) {
	unsigned k = 0, offered = 0, fewer = 0, now = 0;
	size_t members = 0;
	int rc;
	if (o->value) {
		char *end = NULL;
		const unsigned long want = strtoul(o->value, &end, 10);
		if (!*o->value || *end || !want || want > 255) {
			say("estate-k takes --value K, 1 to as many as are in charge\n");
			return 2;
		}
		if ((rc = fzn_rpc_trusted_k_set(&g_call, (unsigned)want, &now)) != FZN_RPC_OK) return call_failed(rc);
		if (now != want) printf("asked for %lu: it holds once as many have asked as it takes now\n", want);
	}
	if ((rc = fzn_rpc_trusted_k(&g_call, &k, &members, &offered, &fewer)) != FZN_RPC_OK) return call_failed(rc);
	printf("%u of the %zu in charge to change who is in charge\n", k, members);
	/* TAKING ONE OUT would leave one more loss from being locked out: offered now, beside it. */
	if (fewer < k)
		printf("taking one of them out, ask for %u with it (--value %u), or losing one more would leave nobody able to change it\n",
		       fewer, fewer);
	return 0;
}

/* A SPARE PUT AWAY, sec 1870. */
static int do_spare_make(void) {
	char text[FZN_RPC_SPARE_TEXT + 1], key[65];
	const int rc = fzn_rpc_spare_make(&g_call, text, sizeof text, key);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("%s\n", text);
	memset(text, 0, sizeof text);
	fprintf(stderr, "write it down and put it where your devices are not: it is kept on none and not shown again\n"
	                "it takes devices out and puts none in charge: with every device in charge lost it takes them out, "
	                "and only a backup of one of them, restored, puts a device in charge again\n");
	return 0;
}

static int do_spare_list(void) {
	fzn_rpc_spare_t rows[32];
	size_t n = 0;
	const int rc = fzn_rpc_spare_list(&g_call, rows, sizeof rows / sizeof rows[0], &n);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	char made[24];
	for (size_t i = 0; i < n && i < sizeof rows / sizeof rows[0]; i++)
		printf("%s made %s\n", rows[i].key, utc_words(rows[i].made_s, made));
	if (!n) printf("no spare\n");
	return 0;
}

static int do_spare_use(void) {
	char line[512];
	uint64_t seconds = 0;
	size_t len;
	/* NOT AN ARGUMENT, which every program of this machine may read: one line of input. */
	if (isatty(0)) fprintf(stderr, "the spare, as you wrote it down: ");
	if (!fgets(line, sizeof line, stdin)) {
		say("spare-use reads the spare as one line of its input\n");
		return 1;
	}
	len = strcspn(line, "\n");
	const int rc = fzn_rpc_spare_use(&g_call, line, len, &seconds);
	memset(line, 0, sizeof line);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("in hand for %llu s: what host-gone takes out here meanwhile it signs too\n", (unsigned long long)seconds);
	return 0;
}

/* THE SPARE IN HAND PUT AWAY, or how long it counts still (fuzzypickles, 20261223T1358Z). */
static int do_spare_away(void) {
	const int rc = fzn_rpc_spare_away(&g_call);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("the spare counts here no more\n");
	return 0;
}

static int do_spare_state(void) {
	uint64_t seconds = 0;
	int rc = FZN_RPC_OK;
	const int held = fzn_rpc_spare_held(&g_call, &seconds, &rc);
	if (held < 0) return call_failed(rc);
	if (held) printf("a spare is in hand here for %llu s more\n", (unsigned long long)seconds);
	else printf("no spare is in hand here\n");
	return 0;
}

/* THE SECRET, sec 1938. */
static int do_secret_make(void) {
	char words[FZN_RPC_SECRET_WORDS];
	unsigned long steps = 0;
	const int rc = fzn_rpc_secret_make(&g_call, words, &steps);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("%s\n", words);
	memset(words, 0, sizeof words);
	printf("Keep these three words in your head, and nowhere else: they are shown this once.\n"
	       "This device works for about an hour (%lu steps), and then they are in charge;\n"
	       "secret-state says how far it is.\n", steps);
	return 0;
}

static int do_secret_use(void) {
	char line[256];
	unsigned long steps = 0;
	/* NOT AN ARGUMENT, which every program of this machine may read: one line of input. */
	if (isatty(0)) fprintf(stderr, "the secret's three words: ");
	if (!fgets(line, sizeof line, stdin)) {
		say("secret-use reads the three words as one line of its input\n");
		return 1;
	}
	const int rc = fzn_rpc_secret_open(&g_call, line, strcspn(line, "\n"), &steps);
	memset(line, 0, sizeof line);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("being worked through, %lu steps, about an hour; secret-state says how far it is\n", steps);
	return 0;
}

static int do_secret_state(void) {
	static const char *const SAID[] = {"nothing is being worked on, nor has been", "making", "opening", "made: in charge as",
	                                   "opened: in hand as", "the words opened nothing: they are not this estate's secret",
	                                   "the work failed: see this host's log"};
	fzn_rpc_secret_t s;
	const int rc = fzn_rpc_secret_state(&g_call, &s);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (s.state == FZN_RPC_SECRET_MAKING || s.state == FZN_RPC_SECRET_OPENING)
		printf("%s: %lu of %lu steps\n", SAID[s.state], s.done, s.steps);
	else if (s.state == FZN_RPC_SECRET_MADE || s.state == FZN_RPC_SECRET_OPENED)
		printf("%s %.16s\n", SAID[s.state], s.key);
	else
		printf("%s\n", SAID[s.state]);
	return 0;
}

static void lost_line(void *ctx, const fzn_rpc_lost_t *l) {
	size_t *n = ctx;
	(*n)++;
	printf("%s marked %llu%s\n", l->key, (unsigned long long)l->at_s, l->keeps_nothing ? ", nothing it did kept" : "");
}

static int do_host_lost_list(void) {
	size_t n = 0;
	const int rc = fzn_rpc_lost_list(&g_call, lost_line, &n);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!n) printf("nothing is marked lost on this device\n");
	return 0;
}

/* A DEVICE MADE TO RING, sec 2183. */
static void ring_say(const fzn_rpc_ring_t *r) {
	static const char *const SAID[] = {
		"",
		"not reached yet: it is asked again for five minutes",
		"reached: no program there has taken it up yet",
		"it shows that it is looked for, and makes no sound",
		"it rings",
		"nothing there can sound",
		"ended by somebody at the device",
		"it rang for its two minutes, and nobody there ended it",
		"ended from here",
		"refused: it was asked to ring too often, and takes no more for a while",
		"refused: that device does not let this one make it ring",
		"it runs an older fuzznet, which cannot be made to ring: update it first",
		"not reached in five minutes, and asked no more: it may be off, or without a network",
		"refused, having been ended here by hand",
		"refused until --value allowed lets it again",
	};
	const int known = r->state > 0 && r->state < (int)(sizeof SAID / sizeof SAID[0]);
	printf("%.16s%s%s%s: %s", r->key, r->name[0] ? " " : "", r->name, !r->here ? "" : r->state < FZN_RPC_RING_REFUSED ? ", which makes this device ring" : ", which made this device ring",
	       known ? SAID[r->state] : "how it stands is not known to this program");
	if (r->left_s && r->state == FZN_RPC_RING_ENDED) printf(", and it rings for none asked from here for %u s", r->left_s);
	else if (r->left_s) printf(", for %u s more", r->left_s);
	if (r->lost) printf("; it is marked lost here");
	if (r->placed) {
		const int64_t lat = r->lat_e7 < 0 ? -(int64_t)r->lat_e7 : r->lat_e7, lon = r->lon_e7 < 0 ? -(int64_t)r->lon_e7 : r->lon_e7;
		printf("; it was last at %s%lld.%07lld %s%lld.%07lld, at %llu", r->lat_e7 < 0 ? "-" : "", (long long)(lat / 10000000),
		       (long long)(lat % 10000000), r->lon_e7 < 0 ? "-" : "", (long long)(lon / 10000000), (long long)(lon % 10000000),
		       (unsigned long long)r->at_s);
	}
	printf("\n");
}

struct ring_find {
	const char *key;
	fzn_rpc_ring_t *out;
	int all;
	size_t n;
};

static void ring_each(void *ctx, const fzn_rpc_ring_t *r) {
	struct ring_find *f = ctx;
	if (f->all) ring_say(r);
	else if (r->here || strcmp(r->key, f->key) != 0) return;
	else *f->out = *r;
	f->n++;
}

/* UNTIL IT IS KNOWN what comes of it, ten seconds at the most: a program there has eight to take it
 * up. One told to let this one has first to hear that. */
static int host_ring_watch(const char *hex, fzn_rpc_ring_t *r, int halves) {
	int waited, rc;
	for (waited = 0; waited < halves && r->state <= FZN_RPC_RING_TOLD; waited++) {
		struct ring_find f = { hex, r, 0, 0 };
		const struct timespec half = { 0, 500000000L };
		(void)nanosleep(&half, NULL);
		rc = fzn_rpc_ring_list(&g_call, ring_each, &f);
		if (rc != FZN_RPC_OK) return call_failed(rc);
	}
	ring_say(r);
	/* 0 WHERE IT IS HEARD, or may yet be. */
	return r->state >= FZN_RPC_RING_SILENT && r->state != FZN_RPC_RING_ENDED;
}

static int do_host_ring(const cli_opts_t *o) {
	uint8_t key[32];
	char hex[65];
	fzn_rpc_ring_t r;
	int rc;
	if (!host_named("host-ring", o->host, key)) return 1;
	fzn_hex_encode(key, sizeof key, hex);
	if (o->value) {
		if (strcmp(o->value, "insist") == 0) {
			rc = fzn_rpc_ring_insist(&g_call, hex, &r);
			if (rc != FZN_RPC_OK) return call_failed(rc);
			return host_ring_watch(hex, &r, 180);
		}
		if (strcmp(o->value, "stop") != 0) {
			say("host-ring takes --host MACHINE, and --value stop to end it, or insist where it refuses\n");
			return 2;
		}
		rc = fzn_rpc_ring_stop(&g_call, hex);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("it is told to ring no more\n");
		return 0;
	}
	rc = fzn_rpc_ring_start(&g_call, hex, &r);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	return host_ring_watch(hex, &r, 20);
}

static int do_host_ring_list(void) {
	struct ring_find f = { NULL, NULL, 1, 0 };
	const int rc = fzn_rpc_ring_list(&g_call, ring_each, &f);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!f.n) printf("nothing rings, and nothing is asked to\n");
	return 0;
}

static int do_host_ring_here(const cli_opts_t *o) {
	const int end = o->value && strcmp(o->value, "stop") == 0, sounds = o->value && strcmp(o->value, "sounds") == 0;
	const int bar = o->value && strcmp(o->value, "barred") == 0;
	uint8_t key[32];
	char hex[65];
	int rc;
	if (bar || (o->value && strcmp(o->value, "allowed") == 0)) {
		if (!host_named("host-ring-here", o->host, key)) return 1;
		fzn_hex_encode(key, sizeof key, hex);
		rc = fzn_rpc_ring_bar(&g_call, hex, bar);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf(bar ? "it makes this device ring no more, until host-ring-here --value allowed; if it was stolen: host-lost\n"
		           : "it may make this device ring again\n");
		return 0;
	}
	if (!end && !sounds && !(o->value && strcmp(o->value, "shown") == 0)) {
		say("host-ring-here takes --value stop, sounds or shown, or barred or allowed with --host MACHINE\n");
		return 2;
	}
	rc = end ? fzn_rpc_ring_end(&g_call) : fzn_rpc_ring_take(&g_call, sounds);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (end) printf("this device rings no more\n");
	return 0;
}

static int do_peer_rename(const cli_opts_t *o) {
	uint8_t key[32];
	if (!o->host || !o->name || hex_decode(o->host, key, sizeof key) != 0) {
		say("peer-rename requires --host KEY (64 hex) and --name NEW_NAME\n");
		return 2;
	}
	if (name_refused(o->name, 0)) return 1;
	/* A KEY NO CONTACT HAS is refused: the node's rename is an add, and made
	 * a contact the other was never asked about (sec 1982). */
	const char *why = NULL;
	if (!contact_named(&g_call, o->host, &why)) {
		if (why && strcmp(why, "no such contact") == 0)
			say("no contact has the key %.16s...: peer-list lists them, and peer-request asks a new one\n",
			    o->host);
		else
			say("%s\n", why ? why : "no such contact");
		return 1;
	}
	const int rc = fzn_rpc_peer_rename(&g_call, key, o->name, strlen(o->name));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("renamed %s\n", o->name);
	return 0;
}

static int do_block_key(const uint8_t key[32], int on, const char *called) {
	const int rc = fzn_rpc_block(&g_call, key, on);
	cli_safe_t n;
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (on)
		printf("%s is blocked, on every device of yours\n", cli_safe(called, &n));
	else
		printf("%s is blocked no more, and may ask to be a contact\n", cli_safe(called, &n));
	return 0;
}

static int do_peer_remove(const cli_opts_t *o) {
	if (!o->name) {
		say("peer-remove requires --name NAME\n");
		return 2;
	}
	if (!length_in(o->name, 1, CLI_WHO_MAX)) {
		say("invalid peer name\n");
		return 1;
	}
	const int rc = fzn_rpc_peer_remove(&g_call, o->name, strlen(o->name));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("peer removed\n");
	return 0;
}

/* SOMEBODY BLOCKED, sec 2293: a contact by name, somebody who asks to be one by the name they
 * give, somebody blocked by the name kept, or anybody by key. */
static int do_peer_block(const cli_opts_t *o, int on) {
	const char *cmd = on ? "peer-block" : "peer-unblock";
	uint8_t key[32];
	int found = 0, rc;
	cli_safe_t n;
	if (!o->name) {
		say("%s requires --name NAME|KEY\n", cmd);
		return 2;
	}
	if (strlen(o->name) == 64 && hex_decode(o->name, key, 32) == 0) {
		found = 1;
	} else if (on) {
		static fzn_rpc_peer_list_resp_t peers;
		if ((rc = peer_list_active(&g_call, &peers)) != FZN_RPC_OK) return call_failed(rc);
		for (size_t k = 0; k < peers.count && !found; k++)
			if (strcmp(peers.entries[k].name, o->name) == 0) {
				memcpy(key, peers.entries[k].root_pubkey, 32);
				found = 1;
			}
		if (!found) return request_named(cmd, o->name, key) ? do_block_key(key, 1, o->name) : 1;
	} else {
		fzn_rpc_blocked_t *rows = NULL;
		size_t count = 0;
		if ((rc = fzn_rpc_blocked_list(&g_call, &rows, &count)) != FZN_RPC_OK) return call_failed(rc);
		for (size_t k = 0; k < count; k++)
			if (strcmp(rows[k].name, o->name) == 0 && !found++) memcpy(key, rows[k].key, 32);
		free(rows);
		if (found != 1) {
			say(found ? "%s: more than one of those blocked is called %s: give the key peer-blocked prints\n"
			          : "%s: nobody called %s is blocked (peer-blocked lists them)\n", cmd, cli_safe(o->name, &n));
			return 1;
		}
	}
	return do_block_key(key, on, o->name);
}

static int do_peer_blocked(void) {
	fzn_rpc_blocked_t *rows = NULL;
	size_t count = 0;
	const int rc = fzn_rpc_blocked_list(&g_call, &rows, &count);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!count) printf("(nobody is blocked)\n");
	for (size_t k = 0; k < count; k++) {
		cli_safe_t n;
		print_hex(rows[k].key, 32);
		printf(" name=%-16s since: ", rows[k].name[0] ? cli_safe(rows[k].name, &n) : "-");
		print_timestamp(rows[k].at);
		printf("\n");
	}
	free(rows);
	return 0;
}

/* THE NUMBER TO COMPARE, sec 1873: alone it is shown, with --code it is held against the
 * other's as typed or scanned, and with --value this user's word is kept. */
static int do_contact_check(const cli_opts_t *o) {
	fzn_rpc_contact_check_t k;
	int rc;
	if (!o->name) {
		say("contact-check requires --name NAME, and takes --code THEIRS or --value yes|no\n");
		return 2;
	}
	if (o->value && strcmp(o->value, "yes") != 0 && strcmp(o->value, "no") != 0) {
		say("--value is yes or no\n");
		return 2;
	}
	if (o->value) rc = fzn_rpc_contact_checked_set(&g_call, o->name, strlen(o->name), o->value[0] == 'y', &k);
	else rc = fzn_rpc_contact_check(&g_call, o->name, strlen(o->name), &k);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (o->code) {
		const int same = fzn_rpc_contact_check_same(&k, o->code, strlen(o->code));
		if (same < 0) {
			say("that is no number to compare: sixty digits, or FZK1: and them\n");
			return 1;
		}
		printf(same ? "the same: nobody stands between you and them\n"
		            : "NOT the same: you hold another key than theirs, or they another than yours\n");
		return same ? 0 : 2;
	}
	printf("%.35s\n%s\n%s\n", k.spoken, k.spoken + 36, k.code);
	if (k.checked_s) printf("checked %llu\n", (unsigned long long)k.checked_s);
	else printf("not checked: have them read theirs to you, over a call or side by side\n");
	return 0;
}

/* THE LINES WAITING FOR THEIR TIME (fuzznet sec 2186), the first to go first. */
static int do_message_later(void) {
	static const char *const states[] = {
		"", "", " (its time has come, by a clock that may be wrong: it waits until another device agrees)",
		" NOT SENT: no contact or group of yours by then", " NOT SENT: you may not write there any more",
		" NOT SENT: the device it was written on was taken out", ""};
	fzn_rpc_later_line_t *rows = NULL;
	size_t count = 0;
	const int rc = fzn_rpc_later_lines(&g_call, NULL, &rows, &count);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!count) printf("(nothing waits)\n");
	for (size_t i = 0; i < count; i++) {
		const fzn_rpc_later_line_t *k = &rows[i];
		char safe[2 * (CLI_SHOWN_MAX) + 1], shown[CLI_SHOWN_MAX], name[4 * sizeof k->name + 65],
		    when[64];
		print_hex(k->id, sizeof k->id);
		if (k->name_len) fzn_rpc_tty_escape(k->name, k->name_len, name, sizeof name);
		else fzn_hex_encode(k->key, 32, name);
		printf(" %s -> %s%s%s: ", when_said(k->due_ms, when), k->group ? "@" : "", name, states[k->state]);
		if (!k->readable) {
			printf("(its words have not come to this device yet)\n");
			continue;
		}
		line_shown(k->text, shown, sizeof shown);
		printf("%s\n", fzn_rpc_tty_escape(shown, strlen(shown), safe, sizeof safe));
	}
	free(rows);
	return 0;
}

/* ONE OF THEM, by the id message-later prints, changed, sent now, or withdrawn. */
static int do_message_later_do(const char *cmd, const cli_opts_t *o) {
	const int change = strcmp(cmd, "message-later-change") == 0, now = strcmp(cmd, "message-later-now") == 0;
	fzn_rpc_later_line_t *rows = NULL, one;
	size_t count = 0, i;
	uint8_t id[16];
	uint64_t at = 0;
	char when[64];
	if (!o->id || strlen(o->id) != 32 || hex_decode(o->id, id, sizeof id) != 0 || (change && !o->text && !o->later)) {
		say("%s requires --id HEX (32 hex, as message-later prints it)%s\n", cmd,
		    change ? ", and --text TEXT, --later WHEN or both" : "");
		return 2;
	}
	if (change && o->later && !when_of(o->later, &at)) return 2;
	int rc = fzn_rpc_later_lines(&g_call, NULL, &rows, &count);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (i = 0; i < count && memcmp(rows[i].id, id, 16) != 0; i++)
		;
	if (i == count) {
		free(rows);
		say("no line with that id waits: it was sent or withdrawn already, or message-later has another\n");
		return 1;
	}
	one = rows[i];
	if (change && o->text) {
		char words[FZN_RPC_PEER_TEXT_MAX + 1], who[65], line[FZN_RPC_PEER_TEXT_MAX + 1];
		uint8_t answers[FZN_MESSAGE_ID_LEN];
		size_t words_len = strlen(o->text), own_len = 0, at_own = 0;
		const char *own = fzn_message_own_text(one.text, one.text_len, &own_len);
		/* AN ANSWER ANSWERS STILL, a file keeps its place and has its words changed (sec
		 * 2290), and a sticker is not made words of. */
		const int file = one.readable && fzn_message_caption_at(own, own_len) != 0;
		const int reply = fzn_message_reply_parse(one.text, one.text_len, answers, &at_own);
		const int plain = file || (one.readable && !(own_len >= 4u && memcmp(own, "fzn:", 4u) == 0));
		free(rows);
		if (!plain) {
			say("that line is a sticker, or its words have not come to this device: message-later-withdraw it and "
			    "send another\n");
			return 1;
		}
		if (!length_in(o->text, 1, FZN_RPC_PEER_TEXT_MAX)) {
			say("the text is empty, or longer than a line holds, %d bytes\n", FZN_RPC_PEER_TEXT_MAX);
			return 1;
		}
		memcpy(words, o->text, words_len);
		if (one.group && one.name_len && names_marked(one.name, o->text, words, sizeof words, &words_len)) return 1;
		if (file) {
			if (words_len > FZN_ATTACHMENT_WORDS_MAX
			    || !(words_len = fzn_message_edited(own, own_len, words, words_len, line, sizeof line))) {
				say("a file goes with at most %u bytes of words\n", FZN_ATTACHMENT_WORDS_MAX);
				return 1;
			}
			memcpy(words, line, words_len);
		}
		if (reply) {
			const size_t n = fzn_message_reply_write(answers, words, words_len, line, sizeof line);
			if (!n) {
				say("the text is too long for an answer\n");
				return 1;
			}
			memcpy(words, line, n);
			words_len = n;
		}
		fzn_hex_encode(one.key, 32, who);
		fzn_rpc_send_later(&g_call, at ? at : one.due_ms);
		rc = one.group ? fzn_rpc_group_send_as(&g_call, who, 64, words, words_len, id)
		               : fzn_rpc_message_send_as(&g_call, who, 64, words, words_len, id);
	} else {
		free(rows);
		rc = fzn_rpc_later_do(&g_call, one.key, id, change ? FZN_RPC_LATER_MOVE : now ? FZN_RPC_LATER_NOW : FZN_RPC_LATER_WITHDRAW, at);
	}
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (change) printf("waits until %s\n", when_said(at ? at : one.due_ms, when));
	else printf(now ? "sent\n" : "not to be sent\n");
	return 0;
}

static int do_message_send(const cli_opts_t *o) {
	/* A GROUP'S LINE HAS ITS OWN VERB, said as such rather than as --to
	 * missing (sec 1982). */
	if (o->to_group && !o->to) {
		say("message-send is to a contact: a group's line is group-send --group NAME --text TEXT\n");
		return 2;
	}
	if (!o->to || !o->text) {
		say("message-send requires --to NAME --text TEXT\n");
		return 2;
	}
	if (!length_in(o->to, 1, CLI_WHO_MAX)) {
		say("no contact is called that: a name is 1 to %d bytes, a key 64 hex\n", CLI_WHO_MAX);
		return 1;
	}
	if (!o->text[0]) {
		say("--text is empty: a line has something in it\n");
		return 2;
	}
	if (strlen(o->text) > FZN_RPC_PEER_TEXT_MAX) {
		say("the text is %zu bytes, and a line holds at most %d: send it as a file with file-send\n",
		    strlen(o->text), FZN_RPC_PEER_TEXT_MAX);
		return 1;
	}
	if (!later_wanted(o)) return 2;
	const int rc = fzn_rpc_message_send(&g_call, o->to, strlen(o->to), o->text, strlen(o->text));
	if (rc != FZN_RPC_OK) return who_failed(rc, o->to, NULL);
	sent_said("sent (no delivery confirmation)");
	return 0;
}

static int do_sticker_forget(const cli_opts_t *o) {
	uint8_t root[32];
	if (!o->root || hex_decode(o->root, root, sizeof(root)) != 0) {
		say("sticker-forget requires --root HEX (64 hex characters)\n");
		return 2;
	}
	const int rc = fzn_rpc_sticker_forget(&g_call, root);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("ok\n");
	return 0;
}

/* The checklist --item builds, in fuzzypickles sec 22's item layout: one byte of flags,
 * two of length, then the text. */
static uint8_t note_items[FZN_RPC_NOTES_TEXT_MAX];

/*
 * One --item, ENCODED AS IT IS PARSED rather than collected and encoded later,
 * so the cap is enforced against the sequence that will actually be sent. A
 * leading "[x] " marks it done, which is the spelling notes-show prints, so
 * what a person reads back is what they can type in. 0, or -1 said.
 */
static int add_note_item(cli_opts_t *o, const char *it) {
	uint8_t item_flags = 0;
	if (strncmp(it, "[x] ", 4) == 0) {
		item_flags = FZN_NOTE_ITEM_FLAG_CHECKED;
		it += 4;
	} else if (strncmp(it, "[ ] ", 4) == 0) {
		it += 4;
	}
	const size_t n = strlen(it);
	if (n > 0xFFFFu || o->items_len + 3 + n > sizeof(note_items)) {
		say("the checklist is too long for one node\n");
		return -1;
	}
	note_items[o->items_len++] = item_flags;
	note_items[o->items_len++] = (uint8_t)(n >> 8);
	note_items[o->items_len++] = (uint8_t)(n & 0xFFu);
	memcpy(note_items + o->items_len, it, n);
	o->items_len += n;
	o->items = note_items;
	return 0;
}

/* The options; 0, or the exit status of a command line that does not parse. */
static int parse_options(int argc, char **argv, const char *cmd, cli_opts_t *o) {
	const struct {
		const char *flag;
		const char **value;
	} valued[] = {
		{"--node-socket", &o->node_socket},
		{"--at", &o->at},
		{"--later", &o->later},
		{"--name", &o->name},
		{"--for", &o->audience},
		{"--hours", &o->hours},
		{"--days", &o->days},
		{"--carries", &o->carries},
		{"--address", &o->address},
		{"--to-group", &o->to_group},
		{"--to", &o->to},
		{"--contact", &o->to}, /* message-disown's word for the contact, sec 2062 */
		{"--text", &o->text},
		{"--title", &o->title},
		{"--id", &o->id},
		{"--root", &o->root},
		{"--key", &o->key},
		{"--value", &o->value},
		{"--choice", &o->choice},
		{"--if-current", &o->if_current},
		{"--instance", &o->instance},
		{"--type", &o->type},
		{"--duration", &o->duration},
		{"--parent", &o->parent},
		{"--labels", &o->labels},
		{"--from-group", &o->from_group},
		{"--from", &o->from},
		{"--out", &o->out},
		{"--ref", &o->ref},
		{"--peer", &o->peer},
		{"--group", &o->group},
		{"--earlier", &o->earlier},
		{"--subject", &o->subject},
		{"--rule", &o->rule},
		{"--host", &o->host},
		{"--origin", &o->origin},
		{"--kind", &o->kind},
		{"--size", &o->size},
		{"--offset", &o->offset},
		{"--index", &o->index},
		{"--row", &o->row},
		{"--seconds", &o->seconds},
		{"--every", &o->every},
		{"--start", &o->start},
		{"--card", &o->card},
		{"--code", &o->code},
		{"--propose-name", &o->propose_name},
		{"--request-blob", &o->request_blob},
		{"--approval-blob", &o->approval_blob},
		{"--chain-blob", &o->chain_blob},
		{"--identity", &o->identity},
		{"--lat", &o->lat},
		{"--lon", &o->lon},
		{"--accuracy", &o->accuracy},
		{"--altitude", &o->altitude},
	};
	const int importing = strcmp(cmd, "sticker-import") == 0;
	/* ANY NUMBER OF FILES, sec 2301: --root said again, or the words after one. */
	const int freeing = strcmp(cmd, "space-free") == 0;
	for (int i = 2; i < argc; i++) {
		int taken = 0;
		if (freeing && i + 1 < argc && (strcmp(argv[i], "--root") == 0 || strcmp(argv[i], "--id") == 0)) {
			o->import_paths[o->import_count++] = argv[++i];
			continue;
		}
		for (size_t f = 0; f < sizeof valued / sizeof valued[0] && !taken; f++)
			if (strcmp(argv[i], valued[f].flag) == 0 && i + 1 < argc) {
				*valued[f].value = argv[++i];
				taken = 1;
			}
		if (taken) continue;
		if (strcmp(argv[i], "--trash") == 0) {
			/* Moves a note to the trash. It is still there, still syncs, and
			 * still comes back if another device disagrees -- notes-empty-trash
			 * is what actually starts removing it. */
			o->trash = 1;
		} else if (strcmp(argv[i], "--untrash") == 0) {
			o->untrash = 1;
		} else if (strcmp(argv[i], "--backfill") == 0) {
			/* No argument: a bare flag, because it is opt-in and there is
			 * nothing to say but yes. Turning it off again is not offered --
			 * see notes_share_internal.h, a share already backfilled cannot
			 * be un-backfilled, and unshare is what stops a share. */
			o->backfill = 1;
		} else if (strcmp(argv[i], "--private") == 0) {
			o->private_tier = 1;
		} else if (strcmp(argv[i], "--dismiss") == 0) {
			o->dismiss = 1;
		} else if (strcmp(argv[i], "--off") == 0) {
			o->off = 1;
		} else if (strcmp(argv[i], "--here") == 0) {
			o->here = 1;
		} else if (strcmp(argv[i], "--force") == 0) {
			o->force = 1;
		} else if (strcmp(argv[i], "--estate") == 0) {
			o->estate = 1;
		} else if (strcmp(argv[i], "--ids") == 0) {
			o->ids = 1;
		} else if (strcmp(argv[i], "--several") == 0) {
			o->several = 1;
		} else if (strcmp(argv[i], "--option") == 0 && i + 1 < argc) {
			if (o->poll_options == FZN_MESSAGE_POLL_OPTIONS_MAX) {
				say("a poll has at most %u options\n", FZN_MESSAGE_POLL_OPTIONS_MAX);
				return 2;
			}
			o->poll_option[o->poll_options++] = argv[++i];
		} else if (strcmp(argv[i], "--whole") == 0) {
			o->whole = 1;
		} else if (strcmp(argv[i], "--estate") == 0) {
			o->estate = 1;
		} else if (strcmp(argv[i], "--fetch") == 0) {
			o->fetch = 1;
		} else if (strcmp(argv[i], "--public") == 0) {
			o->public_tier = 1;
		} else if (strcmp(argv[i], "--enable") == 0) {
			o->share_enable = 1;
			o->share_given = 1;
		} else if (strcmp(argv[i], "--disable") == 0) {
			o->share_enable = 0;
			o->share_given = 1;
		} else if (strcmp(argv[i], "--my-address") == 0 && i + 1 < argc) {
			/* Read and not used: a node's own card carries where it is
			 * reached, and fuzznet's live check still passes this. */
			i++;
		} else if (strcmp(argv[i], "--item") == 0 && i + 1 < argc) {
			if (add_note_item(o, argv[++i]) != 0) return 2;
		} else if (strcmp(argv[i], "--precision") == 0 && i + 1 < argc) {
			const char *p = argv[++i];
			if (strcmp(p, "exact") == 0) {
				o->precision = FZN_RPC_LOCATION_PRECISION_EXACT;
			} else if (strcmp(p, "coarse") == 0) {
				o->precision = FZN_RPC_LOCATION_PRECISION_COARSE;
			} else if (strcmp(p, "region") == 0) {
				o->precision = FZN_RPC_LOCATION_PRECISION_REGION;
			} else {
				say("--precision must be exact, coarse, or region\n");
				return 2;
			}
		} else if (strcmp(argv[i], "--file") == 0 && i + 1 < argc) {
			o->file = argv[++i];
			/* sticker-import takes any number: --file repeated, the paths a
			 * shell glob after --file expands to, or a quoted pattern. */
			if (importing) o->import_paths[o->import_count++] = o->file;
		} else if ((importing || freeing) && o->import_count > 0 && argv[i][0] != '-') {
			o->import_paths[o->import_count++] = argv[i];
		} else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
			o->help = 1;
		} else {
			/* WHAT WAS WRONG, sec 1982, before the command's lines. */
			int valued_flag = strcmp(argv[i], "--my-address") == 0 || strcmp(argv[i], "--item") == 0
			                  || strcmp(argv[i], "--option") == 0 || strcmp(argv[i], "--precision") == 0 || strcmp(argv[i], "--file") == 0;
			for (size_t f = 0; f < sizeof valued / sizeof valued[0]; f++)
				if (strcmp(argv[i], valued[f].flag) == 0) valued_flag = 1;
			if (valued_flag) say("%s: %s needs a value after it\n", cmd, argv[i]);
			else if (strncmp(argv[i], "--", 2) == 0) return option_unknown(cmd, argv[i]);
			else say("%s takes no word \"%s\": every value follows the option it is for, as --name VALUE\n", cmd,
			         argv[i]);
			return verb_misused(cmd);
		}
	}
	return 0;
}

/* The command named, or -1 for one that is not. */
/* ANOTHER OF THIS USER'S MACHINES, sec 1834, by its name or key: every
 * command after is asked of it, through this machine's node. */
static fzn_rpc_at_t g_at;

struct at_seek {
	const char *want;
	char key[65];
	size_t found;
};

static void at_one(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	struct at_seek *s = ctx;
	char hex[65];
	fzn_hex_encode(e->host_pubkey, 32, hex);
	if (strcmp(hex, s->want) != 0
	    && (strlen(s->want) != e->name_len || memcmp(s->want, e->name, e->name_len) != 0))
		return;
	memcpy(s->key, hex, sizeof s->key);
	s->found++;
}

/* ---- visits (sec 1835) ---- */
/* A CODE THAT WORKS NOWHERE BUT HERE is said to be, sec 1850. */
static void where_said(void) {
	char where[FZN_RPC_VISIT_WHERE_MAX + 1];
	int inside = 0;
	if (fzn_rpc_visit_where(&g_call, where, &inside) == FZN_RPC_OK && inside)
		say("that code says %s, which this machine's own network alone reaches. For somebody\n"
		    "outside: have the router pass a UDP port on to it, then visit-address --value\n"
		    "\"ROUTER PORT\", and give them the code made after\n", where);
}

static int do_visit_code(const cli_opts_t *o) {
	char code[FZN_RPC_VISIT_CODE_MAX + 1];
	const int fresh = o->value && strcmp(o->value, "new") == 0;
	if (o->value && !fresh) {
		say("visit-code takes --value new, or nothing\n");
		return 2;
	}
	const int rc = fresh ? fzn_rpc_visit_code_new(&g_call, code, sizeof code)
	                     : fzn_rpc_visit_code(&g_call, code, sizeof code);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("%s\n", code);
	where_said();
	return 0;
}

static int do_visit_address(const cli_opts_t *o) {
	char where[FZN_RPC_VISIT_WHERE_MAX + 1];
	int inside = 0;
	int rc = o->value ? fzn_rpc_visit_outside_set(&g_call, strcmp(o->value, "none") == 0 ? NULL : o->value) : FZN_RPC_OK;
	if (rc == FZN_RPC_OK) rc = fzn_rpc_visit_where(&g_call, where, &inside);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("%s\t%s\n", where, inside ? "its own network alone" : "from outside");
	return 0;
}

static int do_visitor_list(void) {
	static fzn_rpc_visitor_t *rows;
	static size_t room;
	size_t n = 0;
	int rc;
	EVERY_ROW(rc, rows, room, n, fzn_rpc_visitors(&g_call, rows, room, &n));
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (size_t i = 0; i < n; i++) {
		char safe[2 * sizeof rows[i].principal];
		fzn_rpc_tty_escape(rows[i].principal, strlen(rows[i].principal), safe, sizeof safe);
		printf("%s\tin %llu s, quiet %llu s\n", safe, (unsigned long long)rows[i].in_s,
		       (unsigned long long)rows[i].quiet_s);
	}
	if (!n) printf("nobody is visiting\n");
	return 0;
}

static int do_visitor_out(const cli_opts_t *o) {
	char who[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1];
	if (!login_who(o, who, sizeof who)) return 1;
	const int rc = fzn_rpc_visitor_out(&g_call, who);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("out\n");
	return 0;
}

/* WHAT A VISITOR CAN BE GRANTED HERE, every subject. */
static fzn_rpc_door_subject_t *g_subjects;
static size_t g_subjects_room;
static int subjects_read(size_t *n) {
	int rc;
	*n = 0;
	EVERY_ROW(rc, g_subjects, g_subjects_room, *n,
	          fzn_rpc_door_subjects(&g_call, g_subjects, g_subjects_room, n));
	return rc;
}

/* SOMEBODY LET IN, in one act (sec 1847): what to give them is what it prints. */
static int do_visitor_let(const cli_opts_t *o) {
	static const char *const LEVELS[] = {"nothing", "look", "change", "all"};
	char who[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], safe[2 * sizeof who], code[FZN_RPC_VISIT_CODE_MAX + 1];
	fzn_rpc_let_t told;
	size_t n = 0;
	int level = o->value ? -1 : FZN_RPC_LET_LOOK;
	if (!login_who(o, who, sizeof who)) return 1;
	for (int i = 0; o->value && i < 4; i++)
		if (!strcmp(o->value, LEVELS[i])) level = i;
	if (level < 0) {
		say("--value is look, change, all or nothing: what they may do with the programs here\n");
		return 2;
	}
	int rc = subjects_read(&n);
	/* NO MORE THAN WAS SAID, of a follower's either (sec 1850). */
	if (rc == FZN_RPC_OK && level <= FZN_RPC_LET_LOOK) rc = fzn_rpc_visitor_narrow(&g_call, who, level);
	memset(&told, 0, sizeof told);
	if (rc == FZN_RPC_OK) rc = fzn_rpc_visitor_let(&g_call, who, level, g_subjects, n, &told);
	if (rc != FZN_RPC_OK) {
		rc = call_failed(rc);
		if (told.password[0]) printf("password\t%s\n", told.password);
		memset(told.password, 0, sizeof told.password);
		return rc;
	}
	if (told.opened) say("the door is open: people with a login for %s may now configure this machine\n", told.audience);
	fzn_rpc_tty_escape(who + (strncmp(who, "login:", 6) == 0 ? 6 : 0), strlen(who + (strncmp(who, "login:", 6) == 0 ? 6 : 0)),
	                   safe, sizeof safe);
	rc = fzn_rpc_visit_code(&g_call, code, sizeof code);
	if (rc == FZN_RPC_OK) {
		printf("code\t%s\n", code);
		where_said();
	}
	/* ASKED BEFORE IT IS WIPED: after, every password was one they had already. */
	const int made = told.password[0] != '\0';
	printf("name\t%s\n", safe);
	if (made) printf("password\t%s\n", told.password);
	memset(told.password, 0, sizeof told.password);
	if (told.password_state == FZN_RPC_PASSWORD_SHORT || told.password_state == FZN_RPC_PASSWORD_MANAGED)
		say("%s's password lets nobody in here, being %s: login-password --name %s --value new\n"
		    "makes another, which everything else they log in to then asks for too\n",
		    safe, told.password_state == FZN_RPC_PASSWORD_SHORT ? "under 15 characters" : "set by somebody only let manage logins",
		    safe);
	else if (!strncmp(who, "login:", 6) && !made) say("the password is the one they have\n");
	return rc == FZN_RPC_OK ? 0 : call_failed(rc);
}

/* THE ESTATE'S RULES, sec 1871. Machines by the name or key of any host on one. */
static fzn_rpc_machine_t g_machines[4096];
static size_t g_machine_n;

struct machine_named {
	const char *want;	/* a host's name or the start of its key */
	char found[17];
	int twice;
};

static void machine_taken(struct machine_named *m, const char *machine) {
	m->twice |= m->found[0] && strcmp(m->found, machine) != 0;
	memcpy(m->found, machine, sizeof m->found);
}

static void machine_by(void *ctx, const fzn_rpc_sibling_entry_t *s) {
	struct machine_named *m = ctx;
	if (s->name_len && !strcmp(s->name, m->want))
		for (size_t i = 0; i < g_machine_n; i++)
			if (memcmp(g_machines[i].host, s->host_pubkey, 32) == 0) machine_taken(m, g_machines[i].machine);
}

static int do_rule_add(const cli_opts_t *o) {
	static const char *const LEVELS[] = {"nothing", "look", "use", "manage"};
	fzn_rpc_visit_rule_t r;
	fzn_rpc_let_t told;
	char who[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], code[FZN_RPC_VISIT_CODE_MAX + 1], id[9];
	uint64_t seconds = 0;
	if (!o->card && !login_who(o, who, sizeof who)) return 1;
	/* A CONTACT'S NAME BARE is two people: the contact as themselves, and a
	 * login of that name, which is what it was taken for without a word
	 * (sec 1982). Both spellings said, neither guessed. */
	if (!o->card && !strchr(o->name, ':')) {
		const char *why = NULL;
		const fzn_rpc_peer_list_entry_t *e = contact_named(&g_call, o->name, &why);
		if (e || (why && strncmp(why, "two", 3) == 0)) {
			char hex[65] = "KEY";
			if (e) fzn_hex_encode(e->root_pubkey, 32, hex);
			say("%s is a contact's name: --name fuzznet:%s for them as themselves, or --name login:%s "
			    "for a login of that name\n",
			    o->name, hex, o->name);
			return 2;
		}
	}
	memset(&r, 0, sizeof r);
	r.level = -1;
	/* AN EXCEPTION to what a rule of nothing takes away: still- and the level it gives. */
	const char *level = o->value;
	if (level && !strncmp(level, "still-", 6)) {
		r.still = 1;
		level += 6;
	}
	for (int i = r.still ? 1 : 0; level && i < 4; i++)
		if (!strcmp(level, LEVELS[i])) r.level = i;
	if (r.level < 0 || (o->key && strlen(o->key) >= sizeof r.what) || (o->seconds && (!u64_arg(o->seconds, &seconds) || !seconds))) {
		say("rule-add takes --name WHO or --card FZC1:..., --value nothing|look|use|manage|still-LEVEL [--key SUBJECT] [--host MACHINE] [--seconds N]\n");
		return 2;
	}
	if (o->key) snprintf(r.what, sizeof r.what, "%s", o->key);
	if (seconds) r.until_s = (uint64_t)time(NULL) + seconds;
	if (o->host) {
		struct machine_named m;
		memset(&m, 0, sizeof m);
		m.want = o->host;
		int rc = fzn_rpc_machines(&g_call, g_machines, sizeof g_machines / sizeof g_machines[0], &g_machine_n);
		if (rc == FZN_RPC_OK) rc = fzn_rpc_siblings_each(&g_call, machine_by, &m);
		/* THIS ONE TOO, by its key or its machine's own digits, as no list of the
		 * others names it. */
		for (size_t i = 0; strlen(o->host) >= 8 && i < g_machine_n; i++) {
			char key[65];
			fzn_hex_encode(g_machines[i].host, 32, key);
			if (!strncmp(key, o->host, strlen(o->host)) || !strcmp(g_machines[i].machine, o->host)) machine_taken(&m, g_machines[i].machine);
		}
		if (rc != FZN_RPC_OK) return call_failed(rc);
		if (!m.found[0] || m.twice) {
			say(m.twice ? "more than one machine is called %s: give a host's key\n" : "no machine of yours is called %s, or it has not said which it is yet\n", o->host);
			return 1;
		}
		snprintf(r.machines[0], sizeof r.machines[0], "%s", m.found);
		r.machine_count = 1;
	}
	/* BY THEIR CARD, once all else is known to be right, as it makes them a contact. */
	if (o->card) {
		char name[FZN_RPC_PEER_NAME_MAX + 1];
		const int rc = fzn_rpc_contact_by_card(&g_call, o->card, strlen(o->card), who, name);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("contact\t%s\n", name);
	}
	snprintf(r.who, sizeof r.who, "%s", who);
	memset(&told, 0, sizeof told);
	int rc = fzn_rpc_visit_rule_everywhere(&g_call, &r, id, &told);
	if (rc != FZN_RPC_OK) rc = call_failed(rc);
	else printf("rule\t%s\n", id);
	if (told.password[0]) printf("password\t%s\n", told.password);
	memset(told.password, 0, sizeof told.password);
	if (rc == 0 && r.level && strncmp(r.who, "machine:", 8) && fzn_rpc_visit_code(&g_call, code, sizeof code) == FZN_RPC_OK)
		say("each machine it reaches gives its own code, by visit-code there; this one's is %s\n", code);
	return rc;
}

static void rule_line(void *ctx, const fzn_rpc_visit_rule_t *r) {
	static const char *const LEVELS[] = {"not touch", "look at", "use", "manage"};
	char who[2 * sizeof r->who];
	(*(size_t *)ctx)++;
	fzn_rpc_tty_escape(r->who, strlen(r->who), who, sizeof who);
	printf("%s\t%s may %s%s %s on ", r->id, who, r->still ? "still " : "", LEVELS[r->level], r->what[0] ? r->what : "everything");
	if (!r->machine_count) printf("every machine");
	for (size_t i = 0; i < r->machine_count; i++) printf("%s%s", i ? ", " : "", r->machines[i]);
	char until[24];
	if (r->until_s) printf(" until %s", utc_words(r->until_s, until));
	printf("\n");
}

static void member_line(void *ctx, const fzn_rpc_visit_member_t *m) {
	char who[2 * sizeof m->who];
	(*(size_t *)ctx)++;
	fzn_rpc_tty_escape(m->who, strlen(m->who), who, sizeof who);
	printf("%s\t%s is in the group %s\n", m->id, who, m->group);
}

static int do_rule_list(void) {
	size_t n = 0;
	int rc = fzn_rpc_visit_rules(&g_call, rule_line, &n);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* AND WHO IS IN EACH GROUP, from a node that has them. */
	rc = fzn_rpc_visit_members(&g_call, member_line, &n);
	if (rc != FZN_RPC_OK && rc != FZN_RPC_ERR_MALFORMED) return call_failed(rc);
	int from = FZN_RPC_RULE_FROM_NONE, chosen = 1;
	if (fzn_rpc_visit_rule_default_chosen(&g_call, &from, &chosen) == FZN_RPC_OK && from != FZN_RPC_RULE_FROM_NONE)
		printf("everybody else of yours may %s%s\n", from == FZN_RPC_RULE_FROM_ALLOW ? "do everything" : "do nothing",
		       chosen ? "" : ", as nobody chose otherwise");
	else if (!n) printf("no rule: what people may do is said at each machine\n");
	return 0;
}

/* ONE MORE IN A GROUP, or one out of it, sec 1892. */
static int do_rule_member(const cli_opts_t *o) {
	char who[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], id[9];
	if (!o->value || !login_who(o, who, sizeof who)) {
		say("rule-member takes --value GROUP and --name WHO\n");
		return 2;
	}
	const int rc = fzn_rpc_visit_member_add(&g_call, o->value, who, id);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("member\t%s\n", id);
	return 0;
}

static int do_rule_member_remove(const cli_opts_t *o) {
	if (!o->id || strlen(o->id) != 8) {
		say("rule-member-remove requires --id, as rule-list prints it\n");
		return 2;
	}
	const int rc = fzn_rpc_visit_member_remove(&g_call, o->id);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("out of the group on every machine\n");
	return 0;
}

/* WHERE THE ESTATE'S RULES START FROM, sec 1888, asked or set. */
static int do_rule_default(const cli_opts_t *o) {
	static const char *const SAID[] = {"each machine says for itself (none)", "nothing is allowed but what a rule gives (deny)",
	                                   "everything is allowed but what a rule takes away (allow)"};
	int from = FZN_RPC_RULE_FROM_NONE, chosen = 1, rc;
	if (o->value) {
		from = !strcmp(o->value, "allow")     ? FZN_RPC_RULE_FROM_ALLOW
		       : !strcmp(o->value, "deny")    ? FZN_RPC_RULE_FROM_DENY
		       : !strcmp(o->value, "none")    ? FZN_RPC_RULE_FROM_NONE
		       : !strcmp(o->value, "default") ? FZN_RPC_RULE_FROM_BUILT
		                                      : -3;
		if (from == -3) {
			say("rule-default takes --value allow|deny|none|default, or nothing to ask\n");
			return 2;
		}
		char made[9];
		if ((rc = fzn_rpc_visit_rule_start(&g_call, from, made)) != FZN_RPC_OK) return call_failed(rc);
		if (made[0]) printf("rule\t%s\tyou manage everything on every machine, made first\n", made);
	}
	if ((rc = fzn_rpc_visit_rule_default_chosen(&g_call, &from, &chosen)) != FZN_RPC_OK) return call_failed(rc);
	printf("%s%s\n", SAID[from + 1], chosen ? "" : ", as nobody chose otherwise");
	return 0;
}

/* WHY somebody may, or may not, at the machine asked: one line gives it or none does. */
static int do_rule_why(const cli_opts_t *o) {
	static const char *const LEVELS[] = {"do nothing with", "look at", "use", "manage"};
	char who[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], safe[2 * sizeof who];
	fzn_rpc_visit_why_t w;
	if (!login_who(o, who, sizeof who)) return 1;
	const int rc = fzn_rpc_visit_why(&g_call, who, o->key, &w);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	fzn_rpc_tty_escape(who, strlen(who), safe, sizeof safe);
	printf("%s may %s %s here", safe, LEVELS[w.level], o->key ? o->key : "everything");
	if (w.rule[0]) printf(", by the rule %s (rule-list)", w.rule);
	else if (!strcmp(w.by, "visit/default")) printf(", as the estate allows everything a rule does not take away");
	else if (w.by[0]) printf(", by this machine's own %s", w.by);
	else printf(": nothing says they may%s", o->key ? "" : "; --key SUBJECT asks of one thing");
	printf("\n");
	if (w.level && !w.open) printf("but the door is shut, so nobody comes in\n");
	if (w.level && !w.login) printf("but they have no login, so they do not come in\n");
	return w.level && w.open && w.login ? 0 : 2;
}

/* WHO HAS A SAY, and what changed of it on another device, the last first. */
static void power_printed(void *ctx, const fzn_rpc_power_t *p) {
	uint64_t *const newest = ctx;
	char line[2 * sizeof p->line + 1], at[24], who[2 * FZN_RPC_PEER_NAME_MAX + 24], by[2 * FZN_RPC_PEER_NAME_MAX + 24];
	if (p->at_s > *newest) *newest = p->at_s;
	fzn_rpc_tty_escape(p->line, strlen(p->line), line, sizeof line);
	/* BY NAME AND BY THE CLOCK, sec 2198; a rule's key is its id. */
	printf("%s %s %s %s%s%s%s%s\n", p->seen ? "    " : "NEW ", utc_words(p->at_s, at),
	       p->kind == FZN_RPC_POWER_DEVICE   ? (p->present ? "let in" : "taken out")
	       : p->kind == FZN_RPC_POWER_CHARGE ? (p->present ? "put in charge" : "no longer in charge")
	                                         : (p->present ? "rule" : "rule ended"),
	       p->kind == FZN_RPC_POWER_RULE ? p->key : machine_called(p->key, who), p->line[0] ? " " : "", line,
	       p->by[0] ? " by " : "", p->by[0] ? machine_called(p->by, by) : "");
}

static int do_power_list(const cli_opts_t *o) {
	uint64_t newest = 0;
	size_t unseen = 0;
	machine_names_read();
	int rc = fzn_rpc_power(&g_call, power_printed, &newest, &unseen);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (!newest) printf("nothing has changed in who has a say since this machine began to look\n");
	if (unseen && o->value && strcmp(o->value, "seen") == 0 && (rc = fzn_rpc_power_seen(&g_call, newest)) != FZN_RPC_OK)
		return call_failed(rc);
	return 0;
}

static int do_rule_remove(const cli_opts_t *o) {
	if (!o->id || strlen(o->id) != 8) {
		say("rule-remove requires --id, as rule-list prints it\n");
		return 2;
	}
	const int rc = fzn_rpc_visit_rule_remove(&g_call, o->id);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("ended on every machine\n");
	return 0;
}

static int do_visitor_forbid(const cli_opts_t *o) {
	char who[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1];
	size_t n = 0;
	if (!login_who(o, who, sizeof who)) return 1;
	int rc = subjects_read(&n);
	if (rc == FZN_RPC_OK) rc = fzn_rpc_visitor_forbid(&g_call, who, g_subjects, n);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("no longer let in\n");
	return 0;
}

static fzn_rpc_visit_t *g_visits;
static size_t g_visits_room;

static const char *visit_state(const fzn_rpc_visit_t *v) {
	return v->state == FZN_RPC_VISIT_ASKING    ? "asking"
	       : v->state == FZN_RPC_VISIT_IN      ? "in"
	       : v->state == FZN_RPC_VISIT_REFUSED ? "refused"
	       : v->state == FZN_RPC_VISIT_BUSY    ? "busy"
	                                           : "did not answer";
}

static int visits_read(size_t *n) {
	int rc;
	*n = 0;
	EVERY_ROW(rc, g_visits, g_visits_room, *n, fzn_rpc_visits(&g_call, g_visits, g_visits_room, n));
	return rc;
}

static int do_visit_list(void) {
	size_t n = 0;
	const int rc = visits_read(&n);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (size_t i = 0; i < n; i++) {
		char safe[2 * sizeof g_visits[i].principal];
		fzn_rpc_tty_escape(g_visits[i].principal, strlen(g_visits[i].principal), safe, sizeof safe);
		printf("%s\t%s\t%s\t%s\n", g_visits[i].host, g_visits[i].where, safe, visit_state(&g_visits[i]));
	}
	if (!n) printf("logged in nowhere\n");
	return 0;
}

static int do_visit_leave(const cli_opts_t *o) {
	if (!o->host || strlen(o->host) != 64) {
		say("visit-leave requires --host KEY (64 hex), as visit-list prints it\n");
		return 2;
	}
	const int rc = fzn_rpc_visit_leave(&g_call, o->host);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("left\n");
	return 0;
}

/* load-show: every machine's load, sec 1867. Nothing is measured until somebody looks, and
 * how busy a processor is takes two readings, so the first asking is followed by a wait. */
static void load_nothing(void *ctx, const fzn_rpc_load_t *l) {
	(void)ctx;
	(void)l;
}

static const char *load_share(uint8_t percent, char out[8]) {
	if (percent == FZN_RPC_LOAD_UNKNOWN) return "-";
	snprintf(out, 8, "%u%%", (unsigned)percent);
	return out;
}

static void load_memory(const char *what, uint64_t used, uint64_t all) {
	if (all)
		printf("  %s %.1f of %.1f GB", what, (double)used / (1u << 30), (double)all / (1u << 30));
}

static void load_print(void *ctx, const fzn_rpc_load_t *l) {
	char name[4 * sizeof l->name], share[8], key[17];
	(void)ctx;
	fzn_hex_encode(l->host, 8, key);
	fzn_rpc_tty_escape(l->name, strlen(l->name), name, sizeof name);
	printf("%s%s%s", name[0] ? name : key, l->own ? " (this one)" : "", l->visited ? " (visited)" : "");
	if (l->state != FZN_RPC_LOAD_SAID) {
		printf("  %s\n", l->state == FZN_RPC_LOAD_CANNOT ? "does not say: an older fuzznet, or a system that shows it none of the figures"
		                  : l->waits                       ? "not asked yet: the estate's hosts are asked in turns"
		                                                   : "has not answered");
		return;
	}
	if (l->load_100 == FZN_RPC_LOAD_NO_LOAD) printf("  load -");
	else printf("  load %u.%02u", (unsigned)(l->load_100 / 100u), (unsigned)(l->load_100 % 100u));
	printf("  processors %s", load_share(l->busy, share));
	load_memory("memory", l->memory_used, l->memory);
	/* IN TURNS, sec 2053: what it said last, which is no silence. */
	if (l->waits) printf("  (%u s ago, asked in turns)", (unsigned)l->age_s);
	else if (l->age_s > 10u) printf("  (%u s ago)", (unsigned)l->age_s);
	printf(l->cpu_count ? "\n " : "");
	for (size_t i = 0; i < l->cpu_count; i++) printf(" %s", load_share(l->cpus[i], share));
	printf("\n");
	for (size_t i = 0; i < l->card_count; i++) {
		printf("  graphics %u %s", (unsigned)l->cards[i].number, load_share(l->cards[i].busy, share));
		load_memory("memory", l->cards[i].memory_used, l->cards[i].memory);
		printf("\n");
	}
}

static int do_load_show(const cli_opts_t *o) {
	/* NOT THROUGH ANOTHER MACHINE: its question goes in binary, which --at
	 * does not carry, and was answered "this fuzznet is too old" (sec 1982);
	 * it says every machine already. */
	if (o->at) {
		say("load-show is not asked through --at: it already says how hard each of your machines works\n");
		return 2;
	}
	const unsigned long every = o->every ? strtoul(o->every, NULL, 10) : 0;
	if (o->every && (!every || every > 60 || strspn(o->every, "0123456789") != strlen(o->every))) {
		say("load-show takes --every S, 1 to 60\n");
		return 2;
	}
	int rc = fzn_rpc_loads(&g_call, every ? (unsigned)every : 1u, load_nothing, NULL);
	for (unsigned wait = every ? (unsigned)every + 1u : 3u; rc == FZN_RPC_OK; wait = (unsigned)every) {
		fflush(stdout);
		sleep(wait);
		rc = fzn_rpc_loads(&g_call, every ? (unsigned)every : 1u, load_print, NULL);
		if (!every) break;
		printf("\n");
	}
	return rc == FZN_RPC_OK ? 0 : call_failed(rc);
}

/* A CONNECTION PAID BY AMOUNT, sec 2400. */
static int do_metered_show(void) {
	static const char *const WHO[] = { "nobody says otherwise", "the network manager says so", "a program here says so",
		                           "the setting net/metered says so" };
	char size[24];
	fzn_rpc_metered_t m;
	const int rc = fzn_rpc_metered(&g_call, &m);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("this connection is %s: %s\n", m.metered ? "paid by amount" : "not paid by amount", WHO[m.by & 3]);
	if (m.metered && m.now) printf("large files move over it all the same, as somebody chose, until it is another\n");
	else if (m.metered) printf("files over %s that nobody asked for wait for another\n", size_words(m.limit, size, sizeof size));
	if (m.waiting) printf("%u file(s) wait, %s\n", (unsigned)m.waiting, size_words(m.waiting_bytes, size, sizeof size));
	if (m.there)
		printf("%u file(s) wait for the connection of the host that has them, %s\n", (unsigned)m.there,
		       size_words(m.there_bytes, size, sizeof size));
	if (m.asked_s) {
		const time_t at = time(NULL) - (time_t)m.asked_s;
		struct tm day;
		char when[32] = "-";
		if (localtime_r(&at, &day)) (void)strftime(when, sizeof when, "%Y-%m-%d %H:%M", &day);
		printf("your other hosts wait for this one's large files since %s\n", when);
	}
	return 0;
}

static int do_metered_set(const cli_opts_t *o) {
	const char *v = o->value;
	int rc;
	if (v && !strcmp(v, "default")) rc = fzn_rpc_config_clear(&g_call, "net.metered", 11);
	else if (v && (!strcmp(v, "yes") || !strcmp(v, "no")))
		rc = fzn_rpc_config_set(&g_call, "net.metered", 11, v[0] == 'y' ? "on" : "off", v[0] == 'y' ? 2 : 3, NULL, 0, NULL);
	else {
		say("metered-set takes --value yes, no or default\n");
		return 2;
	}
	return rc == FZN_RPC_OK ? 0 : call_failed(rc);
}

static int do_metered_now(const cli_opts_t *o) {
	const int rc = fzn_rpc_metered_now(&g_call, !o->off);
	return rc == FZN_RPC_OK ? 0 : call_failed(rc);
}

static fzn_rpc_visited_t *g_visited;
static size_t g_visited_room;
static int visited_read(size_t *n) {
	int rc;
	*n = 0;
	EVERY_ROW(rc, g_visited, g_visited_room, *n, fzn_rpc_visited(&g_call, g_visited, g_visited_room, n));
	return rc;
}

static int do_visited_list(void) {
	size_t n = 0;
	const int rc = visited_read(&n);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	for (size_t i = 0; i < n; i++) {
		char who[2 * sizeof g_visited[i].principal], name[2 * sizeof g_visited[i].name];
		fzn_rpc_tty_escape(g_visited[i].principal, strlen(g_visited[i].principal), who, sizeof who);
		fzn_rpc_tty_escape(g_visited[i].name, strlen(g_visited[i].name), name, sizeof name);
		printf("%s\t%s\t%s\t%s\n", g_visited[i].host, g_visited[i].where, who, name);
	}
	if (!n) printf("let in nowhere yet\n");
	return 0;
}

static int visited_host(const cli_opts_t *o, const char *cmd) {
	if (o->host && strlen(o->host) == 64) return 1;
	say("%s requires --host KEY (64 hex), as visited-list prints it\n", cmd);
	return 0;
}

static int do_visited_name(const cli_opts_t *o) {
	if (!visited_host(o, "visited-name")) return 1;
	const int rc = fzn_rpc_visited_name(&g_call, o->host, o->name);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("named\n");
	return 0;
}

static int do_visited_forget(const cli_opts_t *o) {
	if (!visited_host(o, "visited-forget")) return 1;
	const int rc = fzn_rpc_visited_forget(&g_call, o->host);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	printf("forgotten\n");
	return 0;
}

static int do_visit(const cli_opts_t *o) {
	char who[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], password[130], host[65];
	int named = o->name != NULL;
	if (!o->code == !o->host) {
		say("visit requires --code, as the other machine's visit-code prints it, or --host KEY of one\n"
		    "that let you in before, as visited-list prints it\n");
		return 2;
	}
	if (named && !login_who(o, who, sizeof who)) return 1;
	if (o->host && !named) {
		/* AS WHOEVER THEY WERE THERE, and one who went in by a key does again. */
		size_t n = 0;
		const int lrc = visited_read(&n);
		if (lrc != FZN_RPC_OK) return call_failed(lrc);
		for (size_t i = 0; i < n; i++)
			if (!strcmp(g_visited[i].host, o->host) && strncmp(g_visited[i].principal, "fuzznet:", 8) != 0) {
				snprintf(who, sizeof who, "%s", g_visited[i].principal);
				named = 1;
			}
	}
	if (named && !secret_read("password: ", password, sizeof password)) return 1;
	int rc = fzn_rpc_visit(&g_call, o->code ? o->code : o->host, named ? who : NULL, named ? password : NULL, host);
	memset(password, 0, sizeof password);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* THE NODE GIVES UP at each step within seconds; this waits longer than
	 * both. */
	for (int turn = 0; turn < 100; turn++) {
		const struct timespec little = {0, 150000000};
		size_t n = 0;
		const fzn_rpc_visit_t *v = NULL;
		rc = visits_read(&n);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		/* TWO AT ONE MACHINE, this one coming in and an older: this one's end
		 * is when neither is asking. */
		int asking = 0;
		for (size_t i = 0; i < n; i++)
			if (strcmp(g_visits[i].host, host) == 0) {
				asking |= g_visits[i].state == FZN_RPC_VISIT_ASKING;
				if (!v || g_visits[i].in_s <= v->in_s) v = &g_visits[i];
			}
		if (!asking) {
			if (!v) break;
			if (v->state == FZN_RPC_VISIT_IN) {
				printf("in at %s\n", host);
				return 0;
			}
			if (v->state == FZN_RPC_VISIT_REFUSED)
				say(named ? "that name and password are not let in there\n" : "you are not let in there without a password\n");
			else if (v->state == FZN_RPC_VISIT_BUSY)
				say("too many are at that door: try again in %lu s\n", (unsigned long)v->again_s);
			else say("the machine did not answer: it is off or out of reach, or lets nobody visit\n");
			return v->state == FZN_RPC_VISIT_REFUSED ? 2 : 3;
		}
		(void)nanosleep(&little, NULL);
	}
	say("the machine did not answer\n");
	return 3;
}

/* A MACHINE THIS PERSON LOGGED IN AT, by what they call it, where one alone is called so. */
static int at_called(const char *want, char out[65]) {
	size_t of = 0, hits = 0;
	if (visited_read(&of) != FZN_RPC_OK) return 0;
	for (size_t i = 0; i < of; i++)
		if (strcmp(g_visited[i].name, want) == 0 && g_visited[i].name[0] && !hits++) memcpy(out, g_visited[i].host, 65);
	return hits == 1;
}

/* A MACHINE VISITED by its key, where it is or what it is called here: 1 with its key in
 * `out`. */
static int at_visited(const char *want, char out[65]) {
	size_t n = 0;
	if (visits_read(&n) != FZN_RPC_OK) return 0;
	for (size_t i = 0; i < n; i++) {
		const fzn_rpc_visit_t *v = &g_visits[i];
		const char *port = strrchr(v->where, ':');
		const size_t at = port ? (size_t)(port - v->where) : 0;
		if (v->state != FZN_RPC_VISIT_IN
		    || (strcmp(v->host, want) != 0 && strcmp(v->where, want) != 0
		        && (strlen(want) != at || memcmp(want, v->where, at) != 0)))
			continue;
		memcpy(out, v->host, 65);
		return 1;
	}
	return at_called(want, out);
}

static int at_machine(const char *want) {
	struct at_seek s = {want, "", 0};
	/* BY A NAME THEY GAVE IT FIRST, as the node takes a visit before any other way: the
	 * machine that left this person's hosts (sec 1883) is listed among them by the same
	 * name until its old key is out. */
	if (at_called(want, s.key)) s.found = 1;
	const int rc = s.found ? FZN_RPC_OK : fzn_rpc_siblings_each(&g_call, at_one, &s);
	if (rc != FZN_RPC_OK) {
		(void)call_failed(rc);
		return 0;
	}
	if (!s.found && at_visited(want, s.key)) s.found = 1;
	if (s.found != 1) {
		say(s.found ? "%zu machines go by %s: name it by its key\n"
		            : "no machine of yours (%zu) goes by %s, and you are logged in at none that does\n", s.found,
		    want);
		return 0;
	}
	g_through = g_call;
	return fzn_rpc_init_at(&g_call, &g_at, &g_through, s.key) == FZN_RPC_OK;
}

/* A MACHINE OUT OF THIS PERSON'S ESTATE, sec 1883: seen through from this device, a line as
 * each thing changes. `g_call` speaks to the machine, `g_through` to this host. */
static void apart_lacks(const fzn_rpc_apart_t *a) {
	for (size_t i = 0; i < a->kind_count; i++) say("  %zu %s\n", a->kinds[i].count, a->kinds[i].what);
}

/* THIS HOST OUT OF ITS ESTATE BY ITS OWN ACT, sec 2256. */
static int do_host_leave(const cli_opts_t *o) {
	static fzn_rpc_apart_t a;
	const int anyway = o->value && strcmp(o->value, "anyway") == 0;
	const int go = anyway || (o->value && strcmp(o->value, "yes") == 0);
	int rc, going = 0;
	if (o->value && !go) {
		say("host-leave takes --value yes, or --value anyway where something is only here\n");
		return 2;
	}
	if ((rc = fzn_rpc_apart_ask(&g_call, NULL)) != FZN_RPC_OK) return call_failed(rc);
	for (const time_t began = time(NULL);;) {
		nanosleep(&(struct timespec){ 0, 300000000 }, NULL);
		rc = fzn_rpc_apart(&g_call, &a);
		if (rc != FZN_RPC_OK) {
			(void)call_failed(rc);
			if (going) say("this host was leaving: see on another of your devices whether it is out\n");
			return 1;
		}
		if (a.state == FZN_RPC_APART_ASKING) {
			if (time(NULL) - began < 600) continue;
			say("it has not got to the end of it in ten minutes: ask how it stands later, with the same again\n");
			return 1;
		}
		if (a.state == FZN_RPC_APART_OUT) {
			printf("this host is out of your estate, everything on it is wiped, and the daemon stops\n");
			printf("start it again for a new identity\n");
			return 0;
		}
		if (a.state != FZN_RPC_APART_ALL && a.state != FZN_RPC_APART_LACKING) {
			say("%s\n", a.state == FZN_RPC_APART_FAILED ? a.why : "this host was started again meanwhile: once more");
			return 1;
		}
		/* WHAT IS ONLY HERE, before anything is let go of. Come to light since it was asked, too. */
		if (a.state == FZN_RPC_APART_LACKING && (!anyway || !going)) {
			say("%zu thing(s) here are not on %.16s yet:\n", a.lacking, a.host);
			apart_lacks(&a);
		}
		if (!go) {
			if (a.state == FZN_RPC_APART_ALL) printf("%.16s has everything that is here: %zu thing(s)\n", a.host, a.asked);
			printf("this host would be taken out of your estate and everything on it wiped, with no way back: "
			       "the same again with --value %s\n",
			       a.state == FZN_RPC_APART_ALL ? "yes" : "yes once they are there, or anyway to let them go");
			return 0;
		}
		if (a.state == FZN_RPC_APART_LACKING && !anyway) {
			say("so nothing was done: they come over by themselves in a while, but for files, which are fetched there\n");
			return 1;
		}
		if (going) {
			say("this host stopped leaving: once more\n");
			return 1;
		}
		if ((rc = fzn_rpc_apart_out(&g_call, anyway)) != FZN_RPC_OK) return call_failed(rc);
		going = 1;
	}
}

static int do_machine_apart(const cli_opts_t *o) {
	static fzn_rpc_apart_move_t m;
	static fzn_rpc_at_t beside_at;
	fzn_rpc_t there = g_call, beside;
	char code[512] = "";
	const int go = o->value && strcmp(o->value, "yes") == 0;
	if (!o->at || (o->value && !go)) {
		say("machine-apart requires --at MACHINE, and takes --value yes\n");
		return 2;
	}
	if (o->to) {
		char key[65];
		g_call = g_through;
		const int found = at_visited(o->to, key);
		g_call = there;
		if (!found || fzn_rpc_init_at(&beside, &beside_at, &g_through, key) != FZN_RPC_OK) {
			say("you are logged in at no machine that goes by %s\n", o->to);
			return 1;
		}
	}
	memset(&m, 0, sizeof m);
	snprintf(m.name, sizeof m.name, "%s", o->name ? o->name : o->at);
	size_t last = 0, brought = 0;
	const time_t began = time(NULL);
	for (time_t moved = began; m.at < FZN_RPC_APART_READY;) {
		const int rc = fzn_rpc_apart_tend(&g_through, &there, &m);
		if (rc != FZN_RPC_OK) {
			g_call = m.at == FZN_RPC_APART_STOPPED ? there : g_through;
			if (there.error[0]) g_call = there;
			return call_failed(rc);
		}
		if (m.brought != brought) {
			say("%zu thing(s) only %s had are being brought here\n", m.brought - brought, o->at);
			brought = m.brought;
			moved = time(NULL);
		}
		if (m.told.state == FZN_RPC_APART_LACKING && m.told.lacking != last) {
			say("this device still lacks %zu thing(s) that are on %s:\n", m.told.lacking, o->at);
			apart_lacks(&m.told);
			last = m.told.lacking;
			moved = time(NULL);
		}
		/* NOTHING NEW in five minutes: what is left does not come by itself. */
		if (time(NULL) - moved > 300) {
			say("it has not changed in five minutes, so nothing was done: look at what is named above, and try again\n");
			return 1;
		}
		nanosleep(&(struct timespec){ 0, 300000000 }, NULL);
	}
	if (m.at == FZN_RPC_APART_STOPPED) {
		say("%s\n", m.error);
		return 1;
	}
	printf("this device has everything of yours that is on %s: %zu thing(s)\n", o->at, m.told.asked);
	if (!go) {
		printf("it may go: the same again with --value yes. Until machine-apart-end it can come back, whole\n");
		return 0;
	}
	if (o->to) {
		const int rc = fzn_rpc_device_invite(&beside, code, sizeof code);
		if (rc != FZN_RPC_OK) {
			g_call = beside;
			return call_failed(rc);
		}
	}
	const int rc = fzn_rpc_apart_go(&there, &m, o->to ? code : NULL);
	memset(code, 0, sizeof code);
	if (rc != FZN_RPC_OK) {
		g_call = there;
		return call_failed(rc);
	}
	printf("%s is another host now, %s\n", o->at, m.key);
	for (const time_t from = time(NULL); m.at == FZN_RPC_APART_GOING && time(NULL) - from < 300;) {
		(void)fzn_rpc_apart_tend(&g_through, NULL, &m);
		nanosleep(&(struct timespec){ 0, 300000000 }, NULL);
	}
	if (m.at != FZN_RPC_APART_IN) {
		say("%s\n", m.at == FZN_RPC_APART_STOPPED ? m.error : "it has not let this device in yet. It is let in by its code:");
		if (m.code[0]) say("  visit --code %s\n", m.code);
		return 1;
	}
	printf("you are logged in there as yourself: --at %s\n", m.name);
	printf("when all is as you want it: machine-apart-end --at %s --value yes. To undo it: machine-apart-back --at %s\n", m.name,
	       m.name);
	return 0;
}

static int do_machine_apart_back(const cli_opts_t *o) {
	char key[sizeof g_at.host];
	if (!o->at) {
		say("machine-apart-back requires --at MACHINE\n");
		return 2;
	}
	snprintf(key, sizeof key, "%s", g_at.host);
	const int rc = fzn_rpc_apart_back(&g_call);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	/* THE ONE THAT IS NO MORE, a contact and a login to nothing. One beside another
	 * machine was never a contact. */
	(void)fzn_rpc_visit_leave(&g_through, key);
	(void)fzn_rpc_visited_forget(&g_through, key);
	(void)fzn_rpc_peer_remove(&g_through, key, 64);
	printf("%s is on its way back among your own hosts, as it was\n", o->at);
	return 0;
}

static int do_machine_apart_end(const cli_opts_t *o) {
	static fzn_rpc_apart_t a;
	size_t files = 0;
	if (!o->at || !o->value || strcmp(o->value, "yes") != 0) {
		say("machine-apart-end requires --at MACHINE and --value yes: there is no way back from it\n");
		return 2;
	}
	int rc = fzn_rpc_apart(&g_call, &a);
	if (rc != FZN_RPC_OK) return call_failed(rc);
	if (a.state != FZN_RPC_APART_IS && a.state != FZN_RPC_APART_ENDING) {
		say("%s keeps nothing aside: it has not left your hosts, or this was done already\n", o->at);
		return 1;
	}
	char was[65];
	snprintf(was, sizeof was, "%s", a.was);
	if (a.state == FZN_RPC_APART_IS && (rc = fzn_rpc_apart_end(&g_call)) != FZN_RPC_OK) return call_failed(rc);
	/* NOT FAILED by one answer lost: it goes on there whoever asks. */
	for (int lost = 0; lost < 20;) {
		if (fzn_rpc_apart(&g_call, &a) != FZN_RPC_OK) lost++;
		else if (a.state != FZN_RPC_APART_ENDING) break;
		else files = a.asked;
		nanosleep(&(struct timespec){ 0, 200000000 }, NULL);
	}
	if (a.state != FZN_RPC_APART_NONE) {
		say("%zu file(s) of yours are gone from %s, and more go: the same again in a while\n", files, o->at);
		return 1;
	}
	printf("what %s kept of yours is gone\n", o->at);
	if ((rc = fzn_rpc_apart_forget(&g_through, was)) != FZN_RPC_OK) {
		g_call = g_through;
		say("the key it had is among your hosts still: host-revoke --host %s\n", was);
		return call_failed(rc);
	}
	printf("the key it had is out of your hosts\n");
	return 0;
}

/*
 * A NODE WHOSE DISK TAKES NO WRITES, said after any command it answered (sec
 * 1981): what it took is held in memory only and goes if it stops before room
 * is made, where its answer -- an id, "sent" -- reads as if it stood. Every
 * command, since a read on such a node is as worth the warning, and a list of
 * the writing ones is one more thing to keep right. On stderr, so what a script
 * parses from stdout is as it was. Nothing said where the node does not answer.
 */
static void held_said(const char *socket) {
	static fzn_rpc_t asked;
	int in_memory = 0;
	size_t held = 0;
	if (!g_call.answered) return;
	fzn_rpc_init(&asked);
	if (fzn_rpc_set_node_socket(&asked, socket) != 0
	    || fzn_rpc_store_held(&asked, &in_memory, &held) != FZN_RPC_OK || !in_memory)
		return;
	say("held in memory only: this machine's disk takes none of the node's writes (%zu row(s) "
	    "wait for room), and what it holds is lost if the node stops before room is made\n",
	    held);
}

static int run_command(const char *cmd, const cli_opts_t *o) {
	if (strcmp(cmd, "status") == 0) return do_status();
	if (strcmp(cmd, "load-show") == 0) return do_load_show(o);
	if (strcmp(cmd, "metered-show") == 0) return do_metered_show();
	if (strcmp(cmd, "metered-set") == 0) return do_metered_set(o);
	if (strcmp(cmd, "metered-now") == 0) return do_metered_now(o);
	if (strcmp(cmd, "sync-load") == 0) return do_sync_load();
	if (strcmp(cmd, "rule-load") == 0) return do_rule_load(o);
	if (strcmp(cmd, "call-watch") == 0) return do_call_watch();
	if (strcmp(cmd, "prekey-show") == 0) return do_prekey_show();
	if (strcmp(cmd, "peer-list") == 0) return do_peer_list();
	if (strcmp(cmd, "peer-rename") == 0) return do_peer_rename(o);
	if (strcmp(cmd, "peer-remove") == 0) return do_peer_remove(o);
	if (strcmp(cmd, "peer-block") == 0) return do_peer_block(o, 1);
	if (strcmp(cmd, "peer-unblock") == 0) return do_peer_block(o, 0);
	if (strcmp(cmd, "peer-blocked") == 0) return do_peer_blocked();
	if (strcmp(cmd, "contact-check") == 0) return do_contact_check(o);
	if (strcmp(cmd, "peer-request") == 0) return do_peer_request(o);
	if (strcmp(cmd, "peer-request-list") == 0) return do_peer_request_list();
	if (strcmp(cmd, "group-ask-contact") == 0) return do_group_ask_contact(o);
	if (strcmp(cmd, "group-code") == 0) return do_group_code(o);
	if (strcmp(cmd, "group-code-end") == 0) return do_group_code_end(o);
	if (strcmp(cmd, "group-join") == 0) return do_group_join(o, 1);
	if (strcmp(cmd, "group-join-check") == 0) return do_group_join(o, 0);
	if (strcmp(cmd, "group-join-list") == 0) return do_group_join_list();
	if (strcmp(cmd, "group-join-end") == 0) return do_group_join_end(o);
	if (strcmp(cmd, "peer-request-approve") == 0) return do_peer_request_approve(o);
	if (strcmp(cmd, "peer-request-reject") == 0) return do_peer_request_reject(o);
	if (strcmp(cmd, "contact-card-show") == 0) return do_contact_card_show(o);
	if (strcmp(cmd, "picture-set") == 0) return do_picture_set(o, 0);
	if (strcmp(cmd, "picture-clear") == 0) return do_picture_clear(o, 0);
	if (strcmp(cmd, "group-picture-set") == 0) return do_picture_set(o, 1);
	if (strcmp(cmd, "group-picture-clear") == 0) return do_picture_clear(o, 1);
	if (strcmp(cmd, "picture-get") == 0) return do_picture_get(o);
	if (strcmp(cmd, "picture-list") == 0) return do_picture_list();
	if (strcmp(cmd, "name-set") == 0) return do_name_set(o->name);
	if (strcmp(cmd, "name-clear") == 0) return do_name_set("");
	if (strcmp(cmd, "name-list") == 0) return do_name_list();
	if (strcmp(cmd, "message-send") == 0) return do_message_send(o);
	if (strcmp(cmd, "search") == 0) return do_search(o);
	if (strcmp(cmd, "inbox") == 0) return do_inbox(o);
	if (strcmp(cmd, "group-lines") == 0) return do_group_lines(o);
	if (strcmp(cmd, "message-mute") == 0 || strcmp(cmd, "message-unmute") == 0) return do_message_mute(cmd, o);
	if (strcmp(cmd, "message-muted") == 0) return do_message_flagged(FLAGGED_MUTED);
	if (strcmp(cmd, "quiet") == 0 || strcmp(cmd, "quiet-off") == 0) return do_quiet_set(!cmd[5], o);
	if (strcmp(cmd, "quiet-show") == 0) return do_quiet_show();
	if (strcmp(cmd, "quiet-hours") == 0 || strcmp(cmd, "quiet-hours-off") == 0) return do_quiet_hours(!cmd[11], o);
	if (strcmp(cmd, "quiet-through") == 0) return do_quiet_through(1, o);
	if (strcmp(cmd, "quiet-not-through") == 0) return do_quiet_through(0, o);
	if (strcmp(cmd, "message-pinned") == 0) return do_message_flagged(FLAGGED_PINNED);
	if (strcmp(cmd, "message-away") == 0) return do_message_flagged(FLAGGED_AWAY);
	if (strcmp(cmd, "message-put-away") == 0 || strcmp(cmd, "message-bring-back") == 0) return do_message_away(cmd, o);
	if (strcmp(cmd, "message-named") == 0) return do_message_named();
	if (strcmp(cmd, "message-who") == 0) return do_message_who(o);
	if (strcmp(cmd, "message-pin") == 0 || strcmp(cmd, "message-unpin") == 0) return do_message_pin(cmd, o);
	if (strcmp(cmd, "message-export") == 0) return do_message_export(o);
	if (strcmp(cmd, "message-fade") == 0) return do_message_fade(o);
	if (strcmp(cmd, "message-delete") == 0 || strcmp(cmd, "message-clear") == 0) return do_message_let_go(cmd, o);
	if (strcmp(cmd, "message-keep") == 0 || strcmp(cmd, "message-keep-no-more") == 0) return do_message_keep(cmd, o);
	if (strcmp(cmd, "message-heard") == 0) return do_message_heard(o);
	if (strcmp(cmd, "message-kept") == 0) return do_message_kept();
	if (strcmp(cmd, "message-later") == 0) return do_message_later();
	if (strcmp(cmd, "message-later-change") == 0 || strcmp(cmd, "message-later-now") == 0 ||
	    strcmp(cmd, "message-later-withdraw") == 0)
		return do_message_later_do(cmd, o);
	if (strcmp(cmd, "message-typing") == 0 || strcmp(cmd, "message-typing-stop") == 0)
		return do_message_typing(cmd, o);
	if (strcmp(cmd, "message-typing-list") == 0) return do_message_typing_list(o);
	if (strcmp(cmd, "message-reply") == 0 || strcmp(cmd, "message-react") == 0 ||
	    strcmp(cmd, "message-unsend") == 0 || strcmp(cmd, "message-edit") == 0 || strcmp(cmd, "message-disown") == 0)
		return do_message_act(cmd, o);
	if (strcmp(cmd, "message-poll") == 0) return do_message_poll(o);
	if (strcmp(cmd, "message-introduce") == 0) return do_message_introduce(o);
	if (strcmp(cmd, "contact-meet") == 0) return do_contact_meet(o);
	if (strcmp(cmd, "message-pin-line") == 0) return do_message_pin_line(o);
	if (strcmp(cmd, "message-vote") == 0 || strcmp(cmd, "message-votes") == 0 || strcmp(cmd, "message-poll-end") == 0)
		return do_message_vote(cmd, o);
	if (strcmp(cmd, "delivery") == 0) return do_delivery();
	if (strcmp(cmd, "file-send") == 0) return !later_wanted(o) ? 2 : do_file_send(o->to, o->to_group, o->file, o->text, o->whole);
	if (strcmp(cmd, "file-save") == 0) return do_file_save(o->ref, o->out);
	if (strcmp(cmd, "sticker-add") == 0) return do_sticker_add(o->file);
	if (strcmp(cmd, "sticker-import") == 0) {
		if (o->import_count > 1 || (o->import_count == 1 && is_pattern(o->import_paths[0])))
			return do_sticker_import_many(o->import_paths, o->import_count, o->out);
		return do_sticker_import(o->file, o->out);
	}
	if (strcmp(cmd, "sticker-send") == 0) {
		unsigned long long id = 0;
		if (o->id && (parse_count(o->id, UINT64_MAX, &id) != 0 || id == 0)) {
			say("--id must be a sticker number from 1 to 2^64-1\n");
			return 2;
		}
		return do_sticker_send(o->to, o->to_group, o->root, (uint64_t)id, o->text);
	}
	if (strcmp(cmd, "sticker-list") == 0) return do_sticker_list();
	if (strcmp(cmd, "sticker-forget") == 0) return do_sticker_forget(o);
	if (strcmp(cmd, "clock-show") == 0) return do_clock_show();
	if (strcmp(cmd, "lan-discover") == 0) return do_lan_discover();
	if (strcmp(cmd, "addr-observe") == 0) return do_addr_observe();
	if (strcmp(cmd, "transfer-list") == 0) return do_transfer_list();
	if (strcmp(cmd, "link-status") == 0) return do_link_status();
	if (strcmp(cmd, "relay-status") == 0) return do_relay_status();
	if (strcmp(cmd, "log-show") == 0) return do_log_show();
	if (strcmp(cmd, "location-status") == 0) return do_location_status();
	if (strcmp(cmd, "location-show") == 0) return do_location_show(o);
	if (strcmp(cmd, "location-share") == 0) return do_location_share(o);
	if (strcmp(cmd, "location-fetch") == 0) return do_location_fetch(o);
	if (strcmp(cmd, "location-record") == 0) return do_location_record(o);
	if (strcmp(cmd, "notes-import") == 0) return do_notes_import(o->file, o->title);
	if (strcmp(cmd, "notes-add") == 0) return do_notes_add(o);
	if (strcmp(cmd, "notes-edit") == 0) return do_notes_edit(o);
	if (strcmp(cmd, "notes-share") == 0 || strcmp(cmd, "notes-unshare") == 0)
		return do_notes_share(o, cmd);
	if (strcmp(cmd, "notes-shares") == 0) return do_notes_shares();
	if (strcmp(cmd, "notes-show") == 0) return do_notes_show(o);
	if (strcmp(cmd, "notes-keep") == 0) return do_notes_keep(o);
	if (strcmp(cmd, "notes-attach") == 0) return do_notes_attach(o);
	if (strcmp(cmd, "notes-file") == 0) return do_notes_file(o);
	if (strcmp(cmd, "notes-list") == 0) return do_notes_list(o);
	if (strcmp(cmd, "notes-export-vcard") == 0) return do_notes_export(o, 0);
	if (strcmp(cmd, "notes-export-ical") == 0) return do_notes_export(o, 1);
	if (strcmp(cmd, "notes-export-files") == 0) return do_notes_export_files(o);
	if (strcmp(cmd, "notes-export-mbox") == 0) return do_notes_export_mbox(o);
	if (strcmp(cmd, "notes-agenda") == 0) return do_notes_agenda(o);
	if (strcmp(cmd, "notes-tasks") == 0) return do_notes_tasks(o);
	if (strcmp(cmd, "visit-code") == 0) return do_visit_code(o);
	if (strcmp(cmd, "visitor-list") == 0) return do_visitor_list();
	if (strcmp(cmd, "visitor-out") == 0) return do_visitor_out(o);
	if (strcmp(cmd, "visit") == 0) return do_visit(o);
	if (strcmp(cmd, "visit-list") == 0) return do_visit_list();
	if (strcmp(cmd, "visit-leave") == 0) return do_visit_leave(o);
	if (strcmp(cmd, "visit-address") == 0) return do_visit_address(o);
	if (strcmp(cmd, "visitor-let") == 0) return do_visitor_let(o);
	if (strcmp(cmd, "rule-add") == 0) return do_rule_add(o);
	if (strcmp(cmd, "rule-list") == 0) return do_rule_list();
	if (strcmp(cmd, "rule-remove") == 0) return do_rule_remove(o);
	if (strcmp(cmd, "rule-why") == 0) return do_rule_why(o);
	if (strcmp(cmd, "rule-weigh") == 0) return do_rule_weigh(o);
	if (strcmp(cmd, "rule-budget") == 0) return do_rule_budget();
	if (strcmp(cmd, "rule-evaluate") == 0) return do_rule_evaluate(o);
	if (strcmp(cmd, "rule-suspend") == 0) return do_rule_hold(o, FZN_RPC_RULE_SUSPEND, "rule-suspend");
	if (strcmp(cmd, "rule-resume") == 0) return do_rule_hold(o, FZN_RPC_RULE_RESUME, "rule-resume");
	if (strcmp(cmd, "rule-keep") == 0) return do_rule_hold(o, FZN_RPC_RULE_KEEP, "rule-keep");
	if (strcmp(cmd, "rule-unkeep") == 0) return do_rule_hold(o, FZN_RPC_RULE_UNKEEP, "rule-unkeep");
	if (strcmp(cmd, "rule-default") == 0) return do_rule_default(o);
	if (strcmp(cmd, "rule-member") == 0) return do_rule_member(o);
	if (strcmp(cmd, "deploy") == 0) return fzn_cli_deploy(&g_call, o->host, o->value, stdout, stderr);
	if (strcmp(cmd, "rule-member-remove") == 0) return do_rule_member_remove(o);
	if (strcmp(cmd, "power-list") == 0) return do_power_list(o);
	if (strcmp(cmd, "visitor-forbid") == 0) return do_visitor_forbid(o);
	if (strcmp(cmd, "visited-list") == 0) return do_visited_list();
	if (strcmp(cmd, "visited-name") == 0) return do_visited_name(o);
	if (strcmp(cmd, "visited-forget") == 0) return do_visited_forget(o);
	if (strcmp(cmd, "login-list") == 0) return do_login_list(o);
	if (strcmp(cmd, "login-add") == 0) return do_login_change(o, 0);
	if (strcmp(cmd, "login-remove") == 0) return do_login_change(o, 1);
	if (strcmp(cmd, "login-password") == 0) return do_login_password(o, 0);
	if (strcmp(cmd, "login-try") == 0) return do_login_password(o, 1);
	if (strcmp(cmd, "login-device-remove") == 0) return do_login_device_remove(o);
	if (strcmp(cmd, "notes-alarm-put-off") == 0) return do_notes_alarm_put_off(o);
	if (strcmp(cmd, "notes-skip") == 0) return do_notes_skip(o);
	if (strcmp(cmd, "notes-detach") == 0) return do_notes_detach(o);
	if (strcmp(cmd, "notes-split") == 0) return do_notes_split(o);
	if (strcmp(cmd, "notes-merge") == 0) return do_notes_merge(o);
	if (strcmp(cmd, "notes-people") == 0) return do_notes_people(o);
	if (strcmp(cmd, "notes-mail") == 0) return do_notes_mail(o);
	if (strcmp(cmd, "notes-mail-read") == 0) return do_notes_mail_read(o);
	if (strcmp(cmd, "notes-part") == 0) return do_notes_part(o);
	if (strcmp(cmd, "notes-history") == 0) return do_notes_history(o, 0);
	if (strcmp(cmd, "notes-restore") == 0) return do_notes_history(o, 1);
	if (strcmp(cmd, "notes-labels") == 0) return do_notes_labels(o);
	if (strcmp(cmd, "notes-empty-trash") == 0) return do_notes_empty_trash();
	if (strcmp(cmd, "library-add") == 0) return do_library_add(o);
	if (strcmp(cmd, "library-list") == 0) return do_library_list(o->kind);
	if (strcmp(cmd, "library-copies") == 0) return do_library_copies(o->host);
	if (strcmp(cmd, "space") == 0) return do_space(o);
	if (strcmp(cmd, "space-free") == 0) return do_space_free(o);
	if (strcmp(cmd, "job-list") == 0) return do_job_list(o->host);
	if (strcmp(cmd, "music-list") == 0) return do_music_list(o->root);
	if (strcmp(cmd, "photo-list") == 0) return do_photo_list();
	if (strcmp(cmd, "library-read-tags") == 0) return do_library_read_tags();
	if (strcmp(cmd, "library-duplicates") == 0) return do_library_duplicates();
	if (strcmp(cmd, "library-show") == 0) return do_library_show(o);
	if (strcmp(cmd, "library-play") == 0) return do_library_play(o);
	if (strcmp(cmd, "host-list") == 0) return do_host_list();
	if (strcmp(cmd, "host-address") == 0) return do_host_address(o);
	if (strcmp(cmd, "host-remove") == 0) return do_host_unlink(o, cmd, 1);
	if (strcmp(cmd, "host-link") == 0) return do_host_link(o, cmd, 1);
	if (strcmp(cmd, "host-machine-own") == 0) return do_host_machine_own(o);
	if (strcmp(cmd, "host-unlink-here") == 0) return do_host_unlink(o, cmd, 0);
	if (strcmp(cmd, "host-link-here") == 0) return do_host_link(o, cmd, 0);
	if (strcmp(cmd, "host-join-request") == 0) return do_host_join_request(o);
	if (strcmp(cmd, "host-join-approve") == 0) return do_host_join_approve(o);
	if (strcmp(cmd, "host-join-install") == 0) return do_host_join_install(o);
	if (strcmp(cmd, "host-invite") == 0) return do_host_invite();
	if (strcmp(cmd, "host-invite-confirm") == 0) return do_host_invite_confirm(o);
	if (strcmp(cmd, "estate-show") == 0) return do_estate_show();
	if (strcmp(cmd, "estate-confirm") == 0 || strcmp(cmd, "estate-succession-confirm") == 0 ||
	    strcmp(cmd, "estate-root-add") == 0 || strcmp(cmd, "estate-root-remove") == 0 ||
	    strcmp(cmd, "estate-vote") == 0 || strcmp(cmd, "estate-quorum") == 0 ||
	    strcmp(cmd, "estate-profile") == 0 || strcmp(cmd, "estate-vote-setting") == 0)
		return do_estate_act(cmd, o);
	if (strcmp(cmd, "host-invite-waiting") == 0) return do_host_invite_waiting();
	if (strcmp(cmd, "host-invite-grant") == 0) return do_host_invite_answer(o, 1);
	if (strcmp(cmd, "host-invite-refuse") == 0) return do_host_invite_answer(o, 0);
	if (strcmp(cmd, "host-invite-list") == 0) return do_host_invite_list();
	if (strcmp(cmd, "host-invite-end") == 0) return do_host_invite_end(o);
	if (strcmp(cmd, "fork-list") == 0) return do_fork_list();
	if (strcmp(cmd, "fork-settle") == 0) return do_fork_settle(o);
	if (strcmp(cmd, "host-revoke") == 0) return do_host_revoke(o, 0);
	if (strcmp(cmd, "host-lost") == 0) return do_host_lost(o, 0);
	if (strcmp(cmd, "host-found") == 0) return do_host_lost(o, 1);
	if (strcmp(cmd, "host-gone") == 0) return do_host_gone(o);
	if (strcmp(cmd, "host-hand-over") == 0) return do_host_hand_over(o);
	if (strcmp(cmd, "host-leave") == 0) return do_host_leave(o);
	if (strcmp(cmd, "machine-apart") == 0) return do_machine_apart(o);
	if (strcmp(cmd, "machine-apart-back") == 0) return do_machine_apart_back(o);
	if (strcmp(cmd, "machine-apart-end") == 0) return do_machine_apart_end(o);
	if (strcmp(cmd, "spare-make") == 0) return do_spare_make();
	if (strcmp(cmd, "spare-list") == 0) return do_spare_list();
	if (strcmp(cmd, "estate-halt") == 0) return do_halt(1);
	if (strcmp(cmd, "estate-halt-end") == 0) return do_halt(0);
	if (strcmp(cmd, "estate-halted") == 0) return do_halted();
	if (strcmp(cmd, "estate-k") == 0) return do_trusted_k(o);
	if (strcmp(cmd, "estate-fallback") == 0) {
		/* A MACHINE OF THIS ESTATE, by its name or key as host-list prints it (sec 2055). */
		uint8_t key[32];
		char hex[65];
		if (!o->host || !*o->host) {
			say("estate-fallback requires --host MACHINE, its name or key as host-list prints it\n");
			return 2;
		}
		if (!host_named("estate-fallback", o->host, key)) return 1;
		fzn_hex_encode(key, 32, hex);
		const int rc = fzn_rpc_fallback_add(&g_call, hex);
		if (rc != FZN_RPC_OK) return call_failed(rc);
		printf("in charge as a fallback: what it signs alone counts a week later, and never where you answered it\n");
		return 0;
	}
	if (strcmp(cmd, "secret-make") == 0) return do_secret_make();
	if (strcmp(cmd, "secret-use") == 0) return do_secret_use();
	if (strcmp(cmd, "secret-state") == 0) return do_secret_state();
	if (strcmp(cmd, "secret-stop") == 0) {
		const int rc = fzn_rpc_secret_stop(&g_call);
		return rc == FZN_RPC_OK ? 0 : call_failed(rc);
	}
	if (strcmp(cmd, "client-add") == 0) return do_client_add(o);
	if (strcmp(cmd, "client-list") == 0) return do_client_list();
	if (strcmp(cmd, "client-remove") == 0) return do_client_remove(o);
	if (strcmp(cmd, "spare-use") == 0) return do_spare_use();
	if (strcmp(cmd, "spare-away") == 0) return do_spare_away();
	if (strcmp(cmd, "spare-state") == 0) return do_spare_state();
	if (strcmp(cmd, "host-lost-list") == 0) return do_host_lost_list();
	if (strcmp(cmd, "host-ring") == 0) return do_host_ring(o);
	if (strcmp(cmd, "host-ring-list") == 0) return do_host_ring_list();
	if (strcmp(cmd, "host-ring-here") == 0) return do_host_ring_here(o);
	if (strcmp(cmd, "host-unrevoke") == 0) return do_host_revoke(o, 1);
	if (strcmp(cmd, "host-join") == 0) return do_host_join(o);
	if (strcmp(cmd, "cap-grant") == 0) return do_cap_grant(o);
	if (strcmp(cmd, "cap-install") == 0) return do_cap_install(o);
	if (strcmp(cmd, "cap-granted") == 0) return do_cap_granted();
	if (strcmp(cmd, "cap-show") == 0) return do_cap_show();
	if (strcmp(cmd, "config-schema") == 0) return do_config_schema(o);
	if (strcmp(cmd, "config-get") == 0) return do_config_get(o);
	if (strcmp(cmd, "config-set") == 0) return do_config_set(o);
	if (strcmp(cmd, "config-clear") == 0) return do_config_clear(o);
	if (strcmp(cmd, "config-status") == 0) return do_config_status(o);
	if (strcmp(cmd, "identity-backup") == 0) return do_identity_backup(o);
	if (strcmp(cmd, "backup") == 0) return do_backup_file(o, 1);
	if (strcmp(cmd, "restore") == 0) return do_backup_file(o, 0);
	if (strcmp(cmd, "identity-reset") == 0) return do_identity_reset(o);
	if (strcmp(cmd, "group-create") == 0) return do_group_create(o);
	if (strcmp(cmd, "group-add-member") == 0 || strcmp(cmd, "group-remove-member") == 0 ||
	    strcmp(cmd, "group-add-admin") == 0 || strcmp(cmd, "group-remove-admin") == 0)
		return do_group_member(o, cmd);
	if (strcmp(cmd, "group-show") == 0) return do_group_show(o);
	if (strcmp(cmd, "group-hosts") == 0 || strcmp(cmd, "group-host-out") == 0 || strcmp(cmd, "group-host-in") == 0)
		return do_group_hosts(o, cmd);
	if (strcmp(cmd, "group-list") == 0) return do_group_list();
	if (strcmp(cmd, "group-delete") == 0) return do_group_delete(o);
	if (strcmp(cmd, "group-rename") == 0) return do_group_rename(o);
	if (strcmp(cmd, "group-earlier") == 0) return do_group_earlier(o);
	if (strncmp(cmd, "object-", 7) == 0) return do_object(cmd, o);
	if (strncmp(cmd, "hostup-", 7) == 0) return do_hostup(cmd, o);
	if (strncmp(cmd, "alarm-", 6) == 0) return do_alarm(cmd, o);
	if (strncmp(cmd, "named-", 6) == 0) return do_named(cmd, o);
	if (strncmp(cmd, "retention-", 10) == 0) return do_retention(cmd, o);
	if (strcmp(cmd, "group-send") == 0) return do_group_send(o);
	if (strcmp(cmd, "group-history-show") == 0) return do_group_history_show(o);
	if (strcmp(cmd, "blob-add") == 0) return do_blob_add(o);
	if (strcmp(cmd, "blob-status") == 0) return do_blob_status(o);
	if (strcmp(cmd, "blob-remove") == 0) return do_blob_remove(o);
	if (strcmp(cmd, "blob-share") == 0) return do_blob_share(o, 1);
	if (strcmp(cmd, "call") == 0 || strcmp(cmd, "call-list") == 0 || strcmp(cmd, "call-history") == 0 ||
	    strcmp(cmd, "call-answer") == 0 ||
	    strcmp(cmd, "call-decline") == 0 || strcmp(cmd, "call-hangup") == 0)
		return do_call(cmd, o);
	if (strcmp(cmd, "blob-unshare") == 0) return do_blob_share(o, 0);
	if (strcmp(cmd, "blob-export") == 0) return do_blob_export(o);
	if (strcmp(cmd, "blob-scrub") == 0) return do_blob_scrub(o);
	if (strcmp(cmd, "blob-fetch") == 0) return do_blob_fetch(o);
	return -1;
}

int fzn_node_cli_main(int argc, char **argv, const fzn_node_cli_face_t *face) {
	static const fzn_node_cli_face_t plain = { "fuzznet", NULL, NULL, NULL, NULL, NULL, NULL, 0 };
	g_face = face && face->name ? face : &plain;
	/* NO COMMAND: how one is written and where the list is, not the list. */
	if (argc < 2) {
		fprintf(stderr, "usage: %s <command> [--node-socket PATH]\n`%s help` lists every command\n", argv[0],
		        g_face->name);
		return 2;
	}
	/* The first line is the version alone, which a script may parse; who
	 * wrote it goes on a line of its own. */
	if (strcmp(argv[1], "--version") == 0) {
		printf("%s %s\n", g_face->name, g_face->version ? g_face->version : "");
		if (g_face->copyright) printf("%s\n", g_face->copyright);
		return 0;
	}
	if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0 || (strcmp(argv[1], "help") == 0 && argc == 2)) {
		usage_to(stdout, argv[0]);
		return 0;
	}
	/* help VERB: that command's lines, as VERB --help gives them. */
	if (strcmp(argv[1], "help") == 0) {
		if (argc > 3) {
			say("help takes one command, or none for them all\n");
			return 2;
		}
		if (!verb_known(argv[2])) return no_command(argv[2]);
		verb_help(stdout, argv[2]);
		return 0;
	}
	const char *cmd = argv[1];
	static cli_opts_t o;
	o.precision = FZN_RPC_LOCATION_PRECISION_EXACT;
	/* Never more paths than argc. */
	o.import_paths = calloc((size_t)argc, sizeof(*o.import_paths));
	if (!o.import_paths) {
		say("out of memory\n");
		return 1;
	}
	/* THE NODE, by --node-socket, the face's variable or fuzznet's default
	 * socket; a face's own command first, which reads its own arguments. */
	fzn_rpc_init(&g_call);
	const char *flag = NULL, *env = g_face->socket_env ? getenv(g_face->socket_env) : NULL;
	for (int i = 2; i + 1 < argc; i++)
		if (strcmp(argv[i], "--node-socket") == 0) flag = argv[i + 1];
	const char *chosen = flag && *flag ? flag : env && *env ? env : g_face->no_default ? "" : "default";
	if (fzn_rpc_set_node_socket(&g_call, chosen) != 0) {
		say("that node socket path is too long\n");
		return 1;
	}
	if (g_face->command) {
		const int own = g_face->command(g_face->ctx, &g_call, argc, argv);
		if (own >= 0) return own;
	}
	if (!verb_known(cmd)) return no_command(cmd);
	/* WHAT A TASK SAYS, and the command that does one, follow `--` untouched. */
	if (strncmp(cmd, "task-", 5) == 0 || strncmp(cmd, "fact-", 5) == 0) {
		int dash = 2;
		while (dash < argc && strcmp(argv[dash], "--") != 0) dash++;
		const int read = parse_options(dash, argv, cmd, &o);
		if (read != 0) return read;
		if (o.help) {
			verb_help(stdout, cmd);
			return 0;
		}
		if (o.at && !at_machine(o.at)) return 1;
		if (strcmp(cmd, "task-run") != 0) machine_names_read();
		return fzn_cli_task(&g_call, cmd, o.name, dash < argc ? argv + dash + 1 : NULL, task_host_called);
	}
#ifndef _WIN32
	/* THE COMMAND hostup-run runs follows `--`, its own words untouched. */
	if (strcmp(cmd, "hostup-run") == 0) {
		int dash = 2;
		while (dash < argc && strcmp(argv[dash], "--") != 0) dash++;
		const int run_parsed = parse_options(dash, argv, cmd, &o);
		if (run_parsed != 0) return run_parsed;
		if (o.help) {
			verb_help(stdout, cmd);
			return 0;
		}
		return do_hostup_run(&o, dash < argc ? argv + dash + 1 : NULL);
	}
#endif
	const int parsed = parse_options(argc, argv, cmd, &o);
	if (parsed != 0) return parsed;
	if (o.help) {
		verb_help(stdout, cmd);
		return 0;
	}
	if (o.at && !at_machine(o.at)) return 1;
	const int rc = run_command(cmd, &o);
	/* A COMMAND WITH LINES THAT NOTHING HERE RAN: a face's own written
	 * otherwise than they say, which the face handed on. */
	if (rc < 0) {
		say("%s was not written as its lines say\n", cmd);
		return verb_misused(cmd);
	}
	held_said(chosen);
	return rc;
}
