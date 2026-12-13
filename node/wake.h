/*
 * WAKING A HOST, project.md sec 1815: how another host switches it on, as
 * its own `host/wake` setting says, read by every member of the estate while
 * it is off (settings are carried whether or not their host answers).
 *
 *     lan AA:BB:CC:DD:EE:FF [ADDRESS[:PORT]]   a Wake-on-LAN packet, to the
 *                                              broadcast address (or ADDRESS),
 *                                              port 9 unless PORT
 *     object NAME                              set the named object NAME `on`
 *                                              (sec 948) -- a smart plug, a relay
 *
 * A MAC's bytes may be split by `:` or `-`. ADDRESS is IPv4: Wake-on-LAN is a
 * broadcast on the target's own segment, so a member on another network sends
 * a packet that reaches nothing -- harmless, and the member beside it wakes it.
 */
#ifndef FZN_NODE_WAKE_H
#define FZN_NODE_WAKE_H

#include <stddef.h>
#include <stdint.h>

#define FZN_WAKE_KEY "host/wake"
#define FZN_WAKE_PACKET_LEN 102u
#define FZN_WAKE_PORT 9u
#define FZN_WAKE_OBJECT_MAX 32u

typedef enum fzn_wake_kind { FZN_WAKE_NONE = 0, FZN_WAKE_LAN = 1, FZN_WAKE_OBJECT = 2 } fzn_wake_kind_t;

typedef struct fzn_wake {
	fzn_wake_kind_t kind;
	uint8_t mac[6];
	uint8_t address[4]; /* 255.255.255.255 unless named */
	uint16_t port;
	char object[FZN_WAKE_OBJECT_MAX + 1u];
	size_t object_len;
} fzn_wake_t;

/* A SETTING'S VALUE read: 1, or 0 for one out of shape. */
int fzn_wake_parse(const uint8_t *value, size_t len, fzn_wake_t *out);

/* THE MAGIC PACKET: six 0xff, then the MAC sixteen times. */
void fzn_wake_packet(const uint8_t mac[6], uint8_t out[FZN_WAKE_PACKET_LEN]);

/* SENT, a `lan` wake: 0, or -1 where the socket would not send. Never blocks. */
int fzn_wake_send_lan(const fzn_wake_t *w);

#endif /* FZN_NODE_WAKE_H */
