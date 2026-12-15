/*
 * WHAT ELSE HOLDS THIS MACHINE ON, project.md sec 1830: login1's inhibitors,
 * asked as the machine is about to switch itself off (netcfgd, inbox
 * 20261215T0405Z, on the holder's word).
 *
 * Any script holds a machine for as long as it runs, and lets go however it
 * ends, by `elogind-inhibit --what=shutdown --why=... COMMAND`
 * (`systemd-inhibit` where that is logind). `systemctl poweroff` run by root
 * does not wait for such a block itself, so the one switching off asks.
 *
 * ASKED THEN AND KEPT NOWHERE, so there is nothing to set or forget. The
 * system bus is spoken to directly, two calls on a socket: fuzznet links no
 * D-Bus library. The answer's layout is node/login1_reply.situ.
 */
#ifndef FZN_NODE_LOGIN1_H
#define FZN_NODE_LOGIN1_H

#include <stddef.h>
#include <stdint.h>

/* The most one answer may take; a larger one is an answer not read. */
#define FZN_LOGIN1_REPLY_MAX 262144u

/* HOW MANY INHIBITORS BLOCK A SHUTDOWN NOW: 0 for none, and for a machine
 * with no bus or no login1 on it, which holds nothing back. -1 for a bus that
 * did not answer within `timeout_ms`, or not as login1 does: not known.
 * `said` receives the first ones as `WHO: WHY (uid U, pid P)`, or why it is
 * not known, in printable ASCII. The bus is DBUS_SYSTEM_BUS_ADDRESS's first
 * `unix:path=`, else the system's. */
int fzn_login1_blocks(int timeout_ms, char *said, size_t cap);

/* THE SAME FROM AN ANSWER'S BODY, the array alone: -1 for bytes that are not
 * one. For the asking above, and for a test. */
int fzn_login1_blocks_in(const uint8_t *body, size_t len, char *said, size_t cap);

#endif /* FZN_NODE_LOGIN1_H */
