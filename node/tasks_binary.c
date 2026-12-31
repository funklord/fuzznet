/* Tasks asked in binary on the local leg: tasks_binary.h, sec 2212. */
#include "tasks_binary.h"

#include <stdint.h>
#include <string.h>

#include "../wire/cmd.h"
#include "../wire/generated/tasks_local.h"
#include "../wire/generated/tasks_local_build.h"
#include "../wire/status.h"

#define ROW_MAX (13u * 1024u) /* a place with 8 KiB of facts, or a task of 4 */
#define FACTS_MAX 8192u
#define WHY_MAX 1024u

/* A row as it is built, and the message round it: the daemon answers one request at a time. */
static uint8_t row[ROW_MAX], message[ROW_MAX + 16u];

struct answer {
	fzn_node_tasks_put_t put;
	void *ctx;
	int ok;
};

static int status(struct answer *a, fzn_status_t code, const char *why)
{
	uint8_t out[FZN_STATUS_LEN_MAX];
	const size_t n = fzn_status_write(out, sizeof(out), code, why);

	return n && a->put(a->ctx, out, n);
}

static int refused(struct answer *a, fzn_node_tasks_err_t err, const char *why)
{
	uint32_t row_len = 0, n = 0;

	switch (err) {
	case FZN_NODE_TASKS_OK:
		return status(a, FZN_STATUS_OK, NULL);
	case FZN_NODE_TASKS_SAME:
		return status(a, FZN_STATUS_OK, "stated already");
	case FZN_NODE_TASKS_UNDER_WAY:
		return status(a, FZN_STATUS_OK, "under way");
	case FZN_NODE_TASKS_MALFORMED:
		/* ALL THAT IS WRONG WITH THE WORDS, which a STATUS would cut. */
		if (*why
		    && (fzn_tasks_local_why_row_build(row, sizeof(row), (const uint8_t *)why, (uint32_t)strlen(why), &row_len) != SITU_OK
		        || fzn_tasks_local_message_build_why_row(message, sizeof(message), (uint8_t)FZN_CMD_TASKS, row, row_len, &n)
		                   != SITU_OK
		        || !a->put(a->ctx, message, n)))
			return 0;
		return status(a, FZN_STATUS_MALFORMED, *why ? "the words are not a task's" : "not a tasks request");
	case FZN_NODE_TASKS_ABSENT:
		return status(a, FZN_STATUS_ERROR, "no such task");
	case FZN_NODE_TASKS_OVER:
		return status(a, FZN_STATUS_ERROR, "over");
	default:
		return status(a, FZN_STATUS_ERROR, "the records could not be read or written");
	}
}

static uint32_t cut(const char *text, size_t max)
{
	size_t n = strlen(text);

	if (n > max)
		for (n = max; n && ((unsigned char)text[n] & 0xc0u) == 0x80u;)
			n--;
	return (uint32_t)n;
}

/* HOW IT WENT as the message has it, 3 to 6. */
static fzn_task_says_t how_of(uint8_t how)
{
	static const fzn_task_says_t HOW[] = { FZN_TASK_SAYS_DONE, FZN_TASK_SAYS_FAILED, FZN_TASK_SAYS_LATER, FZN_TASK_SAYS_WRONG };

	return HOW[(how - 3u) & 3u];
}

static void task_row(void *ctx, const fzn_node_task_row_t *r)
{
	struct answer *const a = ctx;
	const char *const undone = r->undone ? r->undone : "", *said = r->stands.by ? r->stands.by->text : "";
	uint32_t row_len = 0, n = 0;

	if (!a->ok)
		return;
	/* WHILE IT IS AT IT, what was said is of the try before: told with why it is not done. */
	if (r->stands.state == FZN_TASK_WORKING || r->stands.state == FZN_TASK_CLAIMED)
		said = "";
	a->ok = fzn_tasks_local_task_row_build(row, sizeof(row), (const uint8_t *)r->task->name, cut(r->task->name, 64u),
	                                       (uint8_t)r->stands.state, r->stands.run, r->stands.turn, r->task->at_ms,
	                                       r->stands.since_ms, r->stands.next_run_ms, r->by, (uint32_t)r->able, (uint32_t)r->tried,
	                                       (const uint8_t *)undone, cut(undone, 255u), (const uint8_t *)said, cut(said, 256u),
	                                       (const uint8_t *)r->task->text, cut(r->task->text, FZN_TASK_TEXT_MAX), &row_len)
	                == SITU_OK
	        && fzn_tasks_local_message_build_task_row(message, sizeof(message), (uint8_t)FZN_CMD_TASKS, row, row_len, &n)
	                   == SITU_OK
	        && a->put(a->ctx, message, n);
}

static void place_row(void *ctx, const fzn_node_task_place_t *p)
{
	struct answer *const a = ctx;
	uint32_t row_len = 0, n = 0;

	if (!a->ok)
		return;
	a->ok = fzn_tasks_local_place_row_build(row, sizeof(row), p->host, (uint32_t)p->place, (uint8_t)(p->there ? 1 : 0),
	                                        (uint8_t)(p->spent ? 1 : 0), p->since_ms, p->after_ms, (const uint8_t *)p->why, cut(p->why, 255u),
	                                        (const uint8_t *)p->facts, cut(p->facts, FACTS_MAX), &row_len)
	                == SITU_OK
	        && fzn_tasks_local_message_build_place_row(message, sizeof(message), (uint8_t)FZN_CMD_TASKS, row, row_len, &n)
	                   == SITU_OK
	        && a->put(a->ctx, message, n);
}

static int turn_row(struct answer *a, const fzn_node_task_turn_t *t)
{
	uint32_t row_len = 0, n = 0;

	return fzn_tasks_local_turn_row_build(row, sizeof(row), (const uint8_t *)t->name, cut(t->name, 64u), t->stated_ms, t->run,
	                                      t->turn, t->alive_ms, t->left_ms, (const uint8_t *)t->text, cut(t->text, FZN_TASK_TEXT_MAX),
	                                      &row_len)
	               == SITU_OK
	       && fzn_tasks_local_message_build_turn_row(message, sizeof(message), (uint8_t)FZN_CMD_TASKS, row, row_len, &n) == SITU_OK
	       && a->put(a->ctx, message, n);
}

fzn_node_tasks_needs_t fzn_node_tasks_binary_needs(const uint8_t *msg, size_t len)
{
	switch (len < 2u ? 0 : msg[1]) {
	case FZN_TASKS_LOCAL_OP_LIST:
	case FZN_TASKS_LOCAL_OP_PLAN:
		return FZN_NODE_TASKS_READS;
	case FZN_TASKS_LOCAL_OP_TAKE:
	case FZN_TASKS_LOCAL_OP_ALIVE:
	case FZN_TASKS_LOCAL_OP_ENDED:
	case FZN_TASKS_LOCAL_OP_FACT:
		return FZN_NODE_TASKS_WORKS;
	default:
		return FZN_NODE_TASKS_CHANGES;
	}
}

int fzn_node_tasks_binary(fzn_node_tasks_t *n, const uint8_t *msg, size_t len, fzn_node_tasks_put_t put, void *ctx)
{
	struct answer a = { put, ctx, 1 };
	fzn_node_tasks_err_t err = FZN_NODE_TASKS_MALFORMED;
	char why[WHY_MAX] = "";
	situ_msg_t m;
	situ_view_t v, b;

	if (!put)
		return 0;
	if (!n || !n->records || !n->records->b || !n->self || !n->host_at)
		return status(&a, FZN_STATUS_UNSUPPORTED, "no store for records");
	if (!msg || len > UINT32_MAX)
		return refused(&a, err, why);
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_tasks_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK || fzn_tasks_local_message_validate(v) != SITU_OK)
		return refused(&a, err, why);
	switch (fzn_tasks_local_message_op_get(v)) {
	case FZN_TASKS_LOCAL_OP_STATE:
		if (fzn_tasks_local_message_body_state_view(v, &b) == SITU_OK)
			err = fzn_node_tasks_state(n, (const char *)fzn_tasks_local_worded_name_ptr(b), fzn_tasks_local_worded_name_len(b),
			                           (const char *)fzn_tasks_local_worded_text_ptr(b), fzn_tasks_local_worded_text_len(b), why,
			                           sizeof(why));
		break;
	case FZN_TASKS_LOCAL_OP_AGAIN:
		if (fzn_tasks_local_message_body_again_view(v, &b) == SITU_OK)
			err = fzn_node_tasks_again(n, (const char *)fzn_tasks_local_named_name_ptr(b), fzn_tasks_local_named_name_len(b), why,
			                           sizeof(why));
		break;
	case FZN_TASKS_LOCAL_OP_AGAIN_UNLESS:
		if (fzn_tasks_local_message_body_again_unless_view(v, &b) == SITU_OK)
			err = fzn_node_tasks_again_unless(n, (const char *)fzn_tasks_local_named_name_ptr(b), fzn_tasks_local_named_name_len(b),
			                                  why, sizeof(why));
		break;
	case FZN_TASKS_LOCAL_OP_DROP:
		if (fzn_tasks_local_message_body_drop_view(v, &b) == SITU_OK)
			err = fzn_node_tasks_drop(n, (const char *)fzn_tasks_local_named_name_ptr(b), fzn_tasks_local_named_name_len(b));
		break;
	case FZN_TASKS_LOCAL_OP_LIST:
		err = fzn_node_tasks_each(n, task_row, &a) ? FZN_NODE_TASKS_OK : FZN_NODE_TASKS_BACKEND;
		break;
	case FZN_TASKS_LOCAL_OP_PLAN:
		if (fzn_tasks_local_message_body_plan_view(v, &b) == SITU_OK)
			err = fzn_node_tasks_plan(n, (const char *)fzn_tasks_local_worded_name_ptr(b), fzn_tasks_local_worded_name_len(b),
			                          (const char *)fzn_tasks_local_worded_text_ptr(b), fzn_tasks_local_worded_text_len(b), why,
			                          sizeof(why), place_row, &a);
		break;
	case FZN_TASKS_LOCAL_OP_TAKE: {
		fzn_node_task_turn_t turn;
		int found = 0;

		if (fzn_tasks_local_message_body_take_view(v, &b) == SITU_OK)
			err = fzn_node_tasks_take(n, (const char *)fzn_tasks_local_take_operation_ptr(b), fzn_tasks_local_take_operation_len(b),
			                          fzn_tasks_local_take_places_get(b), &turn, &found);
		if (err == FZN_NODE_TASKS_OK && found)
			a.ok = turn_row(&a, &turn);
		break;
	}
	case FZN_TASKS_LOCAL_OP_ALIVE:
		if (fzn_tasks_local_message_body_alive_view(v, &b) == SITU_OK)
			err = fzn_node_tasks_alive(n, (const char *)fzn_tasks_local_at_name_ptr(b), fzn_tasks_local_at_name_len(b),
			                           fzn_tasks_local_at_stated_ms_get(b), fzn_tasks_local_at_run_get(b),
			                           fzn_tasks_local_at_turn_get(b));
		break;
	case FZN_TASKS_LOCAL_OP_ENDED:
		if (fzn_tasks_local_message_body_ended_view(v, &b) == SITU_OK)
			err = fzn_node_tasks_ended(n, (const char *)fzn_tasks_local_ended_name_ptr(b), fzn_tasks_local_ended_name_len(b),
			                           fzn_tasks_local_ended_stated_ms_get(b), fzn_tasks_local_ended_run_get(b),
			                           fzn_tasks_local_ended_turn_get(b),
			                           how_of(fzn_tasks_local_ended_how_get(b)), fzn_tasks_local_ended_after_ms_get(b),
			                           (const char *)fzn_tasks_local_ended_text_ptr(b), fzn_tasks_local_ended_text_len(b));
		break;
	case FZN_TASKS_LOCAL_OP_FACT:
		if (fzn_tasks_local_message_body_fact_view(v, &b) == SITU_OK)
			err = fzn_node_tasks_fact(n, (const char *)fzn_tasks_local_fact_source_ptr(b), fzn_tasks_local_fact_source_len(b),
			                          (const char *)fzn_tasks_local_fact_text_ptr(b), fzn_tasks_local_fact_text_len(b), 0, why,
			                          sizeof(why));
		break;
	default:
		break;
	}
	/* NO STATUS after rows that did not go: a reader then sees that the list was cut. */
	return a.ok && refused(&a, err, why);
}
