#ifndef MINIZ_EXPORT_H
#define MINIZ_EXPORT_H

/*
 * miniz.h includes "miniz_export.h" unconditionally, and upstream GENERATES
 * that file from CMake to carry shared-library visibility attributes. This
 * tree builds miniz's inflate into its archives from a plain Makefile, so
 * there is nothing to export and the macros are empty (sec 1587, as
 * fuzzypickles' core/src/miniz_export.h).
 *
 * Kept here rather than patched into the submodule, which must stay a
 * pristine checkout.
 */
#define MINIZ_EXPORT
#define MINIZ_NO_EXPORT

#endif /* MINIZ_EXPORT_H */
