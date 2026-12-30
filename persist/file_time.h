/*
 * WHAT A FILE'S CHANGE TIME CAN BE HELD TO, project.md sec 2178: whoever says "this file
 * is as it was" by its times asks here first whether a change could have left them alone.
 *
 * A FILE SYSTEM TAKES ITS TIMES FROM A CLOCK THAT TICKS, some milliseconds at a time, so
 * a file changed right after it was looked at can have the very time it had. A time more
 * than a tick old is past that. Two times never are: one AHEAD of the clock, left by a
 * clock since set back, which a change could be given again later; and one in WHOLE
 * SECONDS, which a file system without room for more keeps, where a second is a tick.
 *
 * INLINE, as two backends that may each be built without the other ask it.
 */
#ifndef FZN_PERSIST_FILE_TIME_H
#define FZN_PERSIST_FILE_TIME_H

#include <stdint.h>
#include <time.h>

/* One tick at 100 Hz, twice. */
#define FZN_FILE_TIME_TICK_NS 20000000u

typedef enum fzn_file_time {
	FZN_FILE_TIME_NEVER = 0, /* ahead of the clock, or in whole seconds */
	FZN_FILE_TIME_SOON = 1,  /* once the clock has ticked */
	FZN_FILE_TIME_PAST = 2   /* a change from now on has another time */
} fzn_file_time_t;

/* ONLY WHERE THE CLOCK IS ASKED FOR, by _POSIX_C_SOURCE: a program in strict C that has all of the
 * installed headers would not compile for these two. */
#ifdef CLOCK_REALTIME
/* `changed` in nanoseconds since 1970, as `st_ctim` says it. */
static inline fzn_file_time_t fzn_file_time_of(uint64_t changed)
{
	struct timespec t;
	uint64_t now;

	if (changed % 1000000000u == 0u || clock_gettime(CLOCK_REALTIME, &t) != 0)
		return FZN_FILE_TIME_NEVER;
	now = (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
	if (changed > now + FZN_FILE_TIME_TICK_NS)
		return FZN_FILE_TIME_NEVER;
	return now > changed + FZN_FILE_TIME_TICK_NS ? FZN_FILE_TIME_PAST : FZN_FILE_TIME_SOON;
}

/* WAITS for `changed` to be past, two ticks at most, and none where it never is: 1 when
 * it is. One wait for the newest of many files is a wait for all of them. */
static inline int fzn_file_time_wait(uint64_t changed)
{
	const struct timespec part = { 0, 2000000 };
	unsigned tries;

	for (tries = 0; tries < 22u && fzn_file_time_of(changed) == FZN_FILE_TIME_SOON; tries++)
		(void)nanosleep(&part, NULL);
	return fzn_file_time_of(changed) == FZN_FILE_TIME_PAST;
}
#endif

#endif /* FZN_PERSIST_FILE_TIME_H */
