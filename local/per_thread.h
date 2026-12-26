/* ROOM A CALL WRITES IS ITS THREAD'S OWN, sec 2090.
 *
 * The typed client is called from several threads, each on a handle of its
 * own: a view asks on a thread of its own while the window goes on asking.
 * Every static a call writes -- a request built, an answer read, a list held
 * between pages -- is therefore declared `static FZN_PER_THREAD`, so that two
 * threads never write the same bytes. One static buffer shared so gave a
 * thread the other's answer (fuzzypickles, 2026-12-26: 42 status calls of
 * 4000 answered OK with the other node's key). `make threadcheck` refuses a
 * writable static in the client's objects that is not.
 *
 * A toolchain or target without thread-local storage defines
 * FZN_NO_THREAD_LOCAL, and each is static, shared, as before: such a program
 * calls from one thread. */
#ifndef FZN_LOCAL_PER_THREAD_H
#define FZN_LOCAL_PER_THREAD_H

#ifdef FZN_NO_THREAD_LOCAL
#define FZN_PER_THREAD
#else
#define FZN_PER_THREAD _Thread_local
#endif

#endif /* FZN_LOCAL_PER_THREAD_H */
