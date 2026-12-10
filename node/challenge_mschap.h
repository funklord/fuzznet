/*
 * THE `mschap` FORM OF A LOGIN'S CHALLENGE, project.md sec 1753: what a
 * device does that proves a password by MSCHAPv2 (RFC 2759) -- phones on a
 * network by PEAP, and the VPNs that still speak it. Nothing here is the
 * network's: the far end of PEAP, EAP or PPP is a consumer's, and hands on
 * the 8-byte challenge already hashed of its three parts, as RFC 2759's
 * ChallengeHash, and the device's 24-byte answer.
 *
 * THE SECRET IS WORTH THE PASSWORD to whoever reads it: it is an MD4 with no
 * salt, the answer three single DES, and either is broken by guessing at
 * speed. It is kept because the devices can do nothing else (the holder,
 * 2026-12-10), sealed to the authorities and for the audiences that take
 * the form alone.
 *
 * MD4 and DES are here and used for nothing else in this library.
 */

#ifndef FZN_NODE_CHALLENGE_MSCHAP_H
#define FZN_NODE_CHALLENGE_MSCHAP_H

#include <stddef.h>
#include <stdint.h>

#include "auth.h"

#define FZN_CHALLENGE_MSCHAP_SECRET 16u
#define FZN_CHALLENGE_MSCHAP_CHALLENGE 8u
#define FZN_CHALLENGE_MSCHAP_ANSWER 24u
#define FZN_CHALLENGE_MSCHAP_PROOF 16u

/* THE FORM, named `mschap`, for `fzn_node_auth_t.forms`. Its proof is the
 * MD4 of the secret, from which the consumer makes the answer the device
 * checks and the session's keys, and which answers no later challenge. A
 * password that is not UTF-8 has no secret. */
extern const fzn_node_auth_form_t fzn_challenge_mschap;

#endif /* FZN_NODE_CHALLENGE_MSCHAP_H */
