/*
 * FAULTS ON PURPOSE, IN A TEST BUILD ONLY, sec 689 step 0b: the network
 * losing, repeating and reordering datagrams, the process dying at a named
 * point of a write, and a disk that fills -- inside fuzznetd, where a live
 * test can reach them, rather than at library level alone
 * (`sim/test/network_test.c`).
 *
 * COMPILED OUT OF EVERY OTHER BUILD. Without FZN_TEST_FAULTS each macro
 * below is a constant and `fault.c` defines nothing, so a production
 * binary carries no switch a stranger could find. `make fuzznetd-faults`
 * builds the one copy that has them, in a build directory of its own.
 *
 * CONFIGURED BY THE ENVIRONMENT, read once at the first use:
 *
 *   FZN_FAULT_SEED=N          the generator's seed; the pid when unset
 *   FZN_FAULT_LOSS=P          drop P per cent of datagrams sent
 *   FZN_FAULT_DUP=P           send P per cent twice
 *   FZN_FAULT_REORDER=P       hold P per cent back until the next is sent
 *   FZN_FAULT_MUTE_FILE=PATH  drop every datagram while PATH exists: a
 *                             host cut off for exactly as long as a test
 *                             says, where loss by chance cannot be timed
 *                             (sec 1149). With ports in it, apart by spaces,
 *                             those sent to one of them alone: one way to a
 *                             host gone and the others not (sec 1875);
 *                             PORT:P drops P per cent of them (sec 1880)
 *   FZN_FAULT_CRASH=NAME[:N]  die by SIGKILL at the Nth reach (1st when
 *                             unset) of the point NAME -- as a power cut
 *                             does: no cleanup, no core
 *   FZN_FAULT_WRITE_BUDGET=B  after B bytes written, every write fails as
 *                             a full disk does, ENOSPC
 *   FZN_FAULT_REFUSE_FILE=PATH  refuse what each REFUSAL POINT named in PATH
 *                             guards, one name a line: the call it stands at
 *                             fails as its own error would say (sec 1823).
 *                             PATH is read again whenever it changes, so a
 *                             test turns a refusal on, sees its alarm, and
 *                             turns it off to see the alarm cleared
 *   FZN_FAULT_DAMAGE=P        damage P per cent of what is sealed to a peer,
 *                             asked or answered, before it is sealed: a host
 *                             that is trusted and lies (sec 2323). Said as
 *                             `fault: damaged`, the first and each hundredth
 *   FZN_FAULT_NO_RAM=1        the store's delta and the journal's held
 *                             rows get no memory (sec 917): a full disk
 *                             then refuses a write, as it did before them
 *
 * Each fault taken is said once on stderr, `fault: ...`, so a test can
 * tell a fault from a failure.
 *
 * AND THE KNOBS, sec 692's bench: `FZN_TUNE_NAME=N` sets a tuning constant
 * for this run, within the bound its site gives, so a sweep needs no
 * rebuild between points. Every other build has each knob its constant.
 */
#ifndef FZN_FAULT_H
#define FZN_FAULT_H

#include <stddef.h>
#include <stdint.h>

typedef enum fzn_fault_datagram {
	FZN_FAULT_SEND = 0, /* send it as usual */
	FZN_FAULT_DROP,     /* report it sent, and send nothing */
	FZN_FAULT_TWICE,    /* send it, and once more */
	FZN_FAULT_HOLD      /* send it after the next one */
} fzn_fault_datagram_t;

#ifdef FZN_TEST_FAULTS

/* What to do with the datagram about to be sent. */
fzn_fault_datagram_t fzn_fault_datagram(unsigned port);

/* The point NAME is reached: dies there when it is the one named. */
void fzn_fault_point(const char *name);

/* `n` bytes are about to be written: 1 to go on, or 0 with errno ENOSPC
 * once the budget is spent. */
int fzn_fault_write(size_t n);

/* 1 while memory may be had for what a disk will not take, 0 with
 * FZN_FAULT_NO_RAM set. */
int fzn_fault_ram(void);

/* 1 while the refusal point NAME is named in FZN_FAULT_REFUSE_FILE: the call
 * there is to fail. Said once a name, the first time it refuses. */
int fzn_fault_refuse(const char *name);

/* WHAT TO SEAL in place of `n` bytes at `p`: those, or a damaged copy of them,
 * good until the next call, its length in `*n`. */
const uint8_t *fzn_fault_damage(const uint8_t *p, size_t *n);

/* THE KNOB `name`: FZN_TUNE_<name> when it is set to 1 to `max`, else
 * `def`. Said once on stderr when it is set. */
unsigned long fzn_fault_tune(const char *name, unsigned long def, unsigned long max);

/* HOW LONG THE MACHINE IS SAID TO HAVE SLEPT, ms: the seconds in the file
 * FZN_FAULT_SLEPT_FILE names, read at each call, 0 with none. Added to the clock
 * that runs through a sleep, so a test needs no machine suspended. */
unsigned long long fzn_fault_slept_ms(void);

#define FZN_FAULT_DATAGRAM(port) fzn_fault_datagram(port)
#define FZN_FAULT_POINT(name) fzn_fault_point(name)
#define FZN_FAULT_WRITE(n) fzn_fault_write(n)
#define FZN_FAULT_RAM() fzn_fault_ram()
#define FZN_FAULT_DAMAGE(p, n) ((p) = fzn_fault_damage(p, &(n)))
#define FZN_FAULT_REFUSE(name) fzn_fault_refuse(name)
#define FZN_TUNE(name, def, max) fzn_fault_tune(name, def, max)
#define FZN_FAULT_SLEPT_MS() fzn_fault_slept_ms()

#else

#define FZN_FAULT_DATAGRAM(port) FZN_FAULT_SEND
#define FZN_FAULT_POINT(name) ((void)0)
#define FZN_FAULT_WRITE(n) 1
#define FZN_FAULT_RAM() 1
#define FZN_FAULT_DAMAGE(p, n) ((void)0)
#define FZN_FAULT_REFUSE(name) 0
#define FZN_TUNE(name, def, max) (def)
#define FZN_FAULT_SLEPT_MS() 0u

#endif

#endif /* FZN_FAULT_H */
