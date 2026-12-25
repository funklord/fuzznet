/*
 * FFmpeg loaded at its first use: media/av.h, project.md sec 2066.
 */
#define FZN_MEDIA_AV_LOADER
#include "av.h"

#ifdef FZN_MEDIA_DECODE_ON

#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include <libavcodec/version.h>
#include <libavformat/version.h>
#include <libavutil/version.h>
#include <libswresample/version.h>

#define SONAME(lib, major) "lib" lib ".so." AV_STRINGIFY(major)

struct fzn_media_av fzn_media_av;

static pthread_once_t once = PTHREAD_ONCE_INIT;
static int ready;
static char why[256];

/* THE LIBRARIES, each of its headers' major version. A function is looked for
 * in each in turn: a library's handle finds its dependencies' too. */
static const char *const sonames[] = {
	SONAME("avformat", LIBAVFORMAT_VERSION_MAJOR),
	SONAME("avcodec", LIBAVCODEC_VERSION_MAJOR),
	SONAME("swresample", LIBSWRESAMPLE_VERSION_MAJOR),
	SONAME("avutil", LIBAVUTIL_VERSION_MAJOR),
};
static void *handles[sizeof(sonames) / sizeof(sonames[0])];

static void *find(const char *name)
{
	size_t i;

	for (i = 0; i < sizeof(handles) / sizeof(handles[0]); i++) {
		void *p = dlsym(handles[i], name);

		if (p)
			return p;
	}
	(void)snprintf(why, sizeof(why), "%s is in none of FFmpeg's libraries", name);
	return NULL;
}

static void load(void)
{
	size_t i;

	for (i = 0; i < sizeof(sonames) / sizeof(sonames[0]); i++)
		if (!(handles[i] = dlopen(sonames[i], RTLD_NOW | RTLD_LOCAL))) {
			const char *e = dlerror();

			(void)snprintf(why, sizeof(why), "%s", e ? e : sonames[i]);
			return;
		}
	/* EACH FOUND, or none used: a function pointer copied from dlsym's
	 * object pointer, which ISO C does not convert. */
#define FZN_MEDIA_AV_FIND(name)                                       \
	{                                                                \
		void *p = find(#name);                                   \
                                                                         \
		if (!p)                                                  \
			return;                                          \
		memcpy(&fzn_media_av.name, &p, sizeof(p));               \
	}
	FZN_MEDIA_AV_EACH(FZN_MEDIA_AV_FIND)
#undef FZN_MEDIA_AV_FIND
	ready = 1;
}

int fzn_media_av_ready(void)
{
	(void)pthread_once(&once, load);
	return ready;
}

const char *fzn_media_av_why(void)
{
	(void)pthread_once(&once, load);
	return ready ? NULL : why;
}

#else

/* ISO C wants a unit to declare something. */
typedef int fzn_media_av_none_t;

#endif
