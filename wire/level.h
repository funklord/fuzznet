/*
 * WHAT TWO BUILDS OF FUZZNET THAT TALK STILL CANNOT DO TOGETHER, sec 2167.
 *
 * FZN_WIRE_GENERATION (`wire/seal.h`) is raised when nothing gets through
 * between two builds. Most breaks are smaller: a group's act gains a field, a
 * share's writers are asked another way, and one thing stops between an older
 * build and a newer one while everything else goes on. Each saw a friend whose
 * groups had gone quiet, and nobody was told why.
 *
 * FZN_WIRE_LEVEL counts those breaks. RAISE IT BY ONE, WITH A ROW BELOW, with
 * any change that stops ONE THING PEOPLE DO between a build from before it and
 * one from after it: a message or a record the older refuses or misreads, an
 * order or a hash the two compute differently. Say what stops as a person names
 * it, lower case, so that it reads in "groups and shared notes may not get
 * through". NOT for a new command or setting the older lacks, which is refused
 * and said where it is asked; not for a change no person would notice; and not
 * where everything stops, which is the generation's.
 *
 * Between a build of level A and one of level B, what is at every level above
 * the lower and up to the higher may not get through. A build from before this
 * says no level and is taken as 0. One newer than this build broke things this
 * one has no words for, so `fzn_wire_level_known` says where the words end.
 *
 * The GUI says these in the person's language: a row here needs its word in
 * gui/clock_notice.cpp too, whose test fails without it.
 */
#ifndef FZN_WIRE_LEVEL_H
#define FZN_WIRE_LEVEL_H

#define FZN_WIRE_LEVEL 3u

/* What stopped at `level`, 1 to FZN_WIRE_LEVEL; NULL for any other. */
static inline const char *fzn_wire_level_broke(unsigned level)
{
	static const char *const BROKE[] = {
		"groups",       /* 1, sec 2040: an ADD carries the member's hosts */
		"shared notes", /* 2, sec 2088: a share's writers are asked a page at a time */
		"what comes after something lost", /* 3, sec 2178: a record that says one is lost */
	};

	/* A LEVEL RAISED WITHOUT ITS WORDS, or words without the level: this
	 * does not compile. */
	(void)sizeof(char[sizeof(BROKE) / sizeof(BROKE[0]) == FZN_WIRE_LEVEL ? 1 : -1]);
	return level && level <= FZN_WIRE_LEVEL ? BROKE[level - 1u] : (const char *)0;
}

/* What stops only once a device of this user's has lost something: between two that have not,
 * there is nothing to say. */
#define FZN_WIRE_LEVEL_LOST 3u

/* Whether what is at `level` stops between a build of `mine` and one of `its`. */
static inline int fzn_wire_level_between(unsigned mine, unsigned its, unsigned level)
{
	return level > (mine < its ? mine : its) && level <= (mine < its ? its : mine);
}

/* Whether this build has words for everything that stops between the two. */
static inline int fzn_wire_level_known(unsigned mine, unsigned its)
{
	return mine <= FZN_WIRE_LEVEL && its <= FZN_WIRE_LEVEL;
}

#endif /* FZN_WIRE_LEVEL_H */
