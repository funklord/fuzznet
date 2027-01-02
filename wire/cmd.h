/*
 * THE CMD, byte 0 of every message one host says to another: a category,
 * project.md sec 1085, the holder's -- "very clear categories of what they
 * do", named CMD_* and SUBCMD_*. Byte 1 is the SUBCMD within it, owned by the
 * module that speaks the category (node/types.h lists them all).
 *
 * In wire/ so any layer names its own category: notes and the log gatherer
 * sit below the node. Every code is one byte, so a category is chosen for
 * clarity alone (sec 1061 measured that a shorter code buys nothing here).
 *
 * 2 was a grab-bag family until sec 1085 split it, retired with the last of
 * it, the call and STATUS, in sec 1087; 5 was the journal's exchange before
 * sec 1047. Neither is given again.
 */
#ifndef FZN_WIRE_CMD_H
#define FZN_WIRE_CMD_H

#define FZN_CMD_FILES 1u     /* spool's transfers, and file references */
#define FZN_CMD_CAUSE 3u     /* the envelope naming a request's causes */
#define FZN_CMD_GATHER 4u    /* a member gathering a host's log */
#define FZN_CMD_RECONCILE 6u /* the journal reconciled */
#define FZN_CMD_EXCHANGE 7u  /* the journal exchanged */
#define FZN_CMD_NOTES 8u     /* notes sync */
#define FZN_CMD_MEMBERS 9u   /* the estate's members */
#define FZN_CMD_MESSAGES 10u /* lines, their keys, delivery and holdings */
#define FZN_CMD_CONTACTS 11u /* a contact's devices and records */
#define FZN_CMD_REACH 12u    /* relays, introductions, addresses, manifests */
#define FZN_CMD_GROUPS 13u   /* groups and their lines */
#define FZN_CMD_STREAMS 14u  /* a stream's records fetched */
#define FZN_CMD_TIME 15u     /* a peer's clock asked */
#define FZN_CMD_RRPC 16u     /* a registered remote procedure, by name */
#define FZN_CMD_SESSION 17u  /* a session asked for and granted */
#define FZN_CMD_CALL 18u     /* a voice or video call: its kind the SUBCMD */
#define FZN_CMD_STATUS 19u   /* ok, or why not: its code the SUBCMD */
#define FZN_CMD_EXTENSION 20u /* the extension's, every SUBCMD its own */
#define FZN_CMD_OBJECTS 21u   /* named objects, the local leg's alone (sec 1152) */
#define FZN_CMD_STICKERS 22u  /* sticker packs saved, the local leg's alone (sec 1172) */
#define FZN_CMD_TRANSFER 23u  /* what this node has moved, the local leg's alone (sec 1177) */
#define FZN_CMD_SETTINGS 24u  /* settings and their forks, the local leg's alone (sec 1187) */
#define FZN_CMD_WANT 25u      /* a kept reply's missing pieces, asked again (sec 1214) */
#define FZN_CMD_SEARCH 26u    /* one search asked of another host (sec 1287) */
#define FZN_CMD_TELEMETRY 27u /* a host's measures while watched (sec 1867) */
#define FZN_CMD_RULE 28u      /* a request made for a rule, its id before it (sec 2068) */
#define FZN_CMD_LOGINS 30u    /* who may log in, and visits made, the local leg's alone (sec 1959) */
#define FZN_CMD_MACHINES 31u  /* this user's machines: held up, lost, alarms, how reached, the local leg's alone (sec 2001) */
#define FZN_CMD_IDENTITY 32u  /* this host's identity and a join's approval, the local leg's alone (sec 2002) */
#define FZN_CMD_CATALOG 33u   /* a file catalog granted, pulled and served (sec 2056) */
#define FZN_CMD_OPENING 34u   /* a round's first questions, several in one message (sec 2174) */
#define FZN_CMD_TASKS 35u     /* tasks done once by the best host, the local leg's alone (sec 2212) */
#define FZN_CMD_METERED 36u   /* a connection paid by amount: asked again, and said here (sec 2400) */

#endif /* FZN_WIRE_CMD_H */
