/*
 * WHAT A YEAR'S STORE COSTS THE CLIENT, sec 2007: `year_probe SOCKET CONTACT
 * GROUP`.
 *
 * Each call a window makes of a host holding a year -- a conversation, a
 * group's, the unread counts, the mail, the address book, the alarms, the
 * status -- made once against a running fuzznetd, and said as
 *
 *     WHAT ms=TIME text=N binary=N rows=N
 *
 * TIME the call's wall time, N the requests it made by the verb and in
 * binary, counted from the client's own debug entries, ROWS what it read.
 * CONTACT a contact's name and GROUP a group's, both by name, as a person
 * names them. A measuring tool: `tool/live_year.py` seeds the host and
 * holds the numbers to their bounds.
 *
 * Exit 0 when every call answered, 1 when one did not, 2 on usage.
 */
#define _POSIX_C_SOURCE 200809L

#include "../local/rpc.h"
#include "../local/rpc_err.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static fzn_rpc_t c;
static unsigned text_asked, binary_asked;
static int failed;
static struct timespec began;

static void counted(void *ctx, fzn_entry_level_t level, const char *subsystem, const char *text)
{
	(void)ctx;
	(void)subsystem;
	if (level != FZN_ENTRY_DEBUG)
		return;
	if (strstr(text, "` answered by "))
		text_asked++;
	else if (strstr(text, "` asked of "))
		binary_asked++;
}

static void start(void)
{
	text_asked = binary_asked = 0;
	clock_gettime(CLOCK_MONOTONIC, &began);
}

static void said(const char *what, int rc, size_t rows)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	const double ms = (double)(now.tv_sec - began.tv_sec) * 1e3 + (double)(now.tv_nsec - began.tv_nsec) / 1e6;
	if (rc != FZN_RPC_OK) {
		failed++;
		printf("%s failed: %s (%d)\n", what, c.error, rc);
		return;
	}
	printf("%s ms=%.1f text=%u binary=%u rows=%zu\n", what, ms, text_asked, binary_asked, rows);
}

static void alarm_one(void *ctx, const fzn_rpc_alarm_t *a)
{
	(void)a;
	++*(size_t *)ctx;
}

int main(int argc, char **argv)
{
	enum { LINES = 100, MANY = 8192 };
	static fzn_rpc_inbox_entry_t lines[LINES];
	static fzn_rpc_group_line_t group[LINES];
	static fzn_rpc_status_resp_t status;
	static fzn_rpc_delivery_list_resp_t owed;
	fzn_rpc_unread_entry_t *unread = calloc(MANY, sizeof *unread);
	fzn_rpc_newest_entry_t *newest = calloc(MANY, sizeof *newest);
	fzn_rpc_mail_row_t *mail = calloc(MANY, sizeof *mail);
	fzn_rpc_person_row_t *people = calloc(MANY, sizeof *people);
	size_t count = 0, total = 0, n = 0;
	int more = 0, rc;

	if (argc != 4) {
		fprintf(stderr, "usage: year_probe SOCKET CONTACT GROUP\n");
		return 2;
	}
	if (!unread || !newest || !mail || !people) {
		fprintf(stderr, "year_probe: no memory for the rows\n");
		return 1;
	}
	fzn_rpc_init(&c);
	if (fzn_rpc_set_node_socket(&c, argv[1]) != 0) {
		fprintf(stderr, "year_probe: %s is no usable socket path\n", argv[1]);
		return 2;
	}
	c.log = counted;
	const char *contact = argv[2], *name = argv[3];

	start();
	rc = fzn_rpc_inbox_lines(&c, contact, strlen(contact), lines, LINES, &count);
	said("inbox-name", rc, count);
	start();
	rc = fzn_rpc_inbox_page(&c, contact, strlen(contact), 8000, lines, LINES, &count, &more);
	said("inbox-deep", rc, count);
	start();
	rc = fzn_rpc_group_lines(&c, name, strlen(name), group, LINES, &count);
	said("group-name", rc, count);
	start();
	rc = fzn_rpc_group_lines_page(&c, name, strlen(name), 1400, group, LINES, &count, &more);
	said("group-deep", rc, count);
	start();
	rc = fzn_rpc_unread_all(&c, unread, MANY, &count, &total);
	said("unread", rc, count);
	start();
	rc = fzn_rpc_newest_all(&c, newest, MANY, &count, &total);
	said("newest", rc, count);
	start();
	rc = fzn_rpc_mail_unread(&c, &n);
	said("mail-unread", rc, n);
	start();
	rc = fzn_rpc_mail(&c, mail, MANY, &count, &total);
	said("mail", rc, count);
	start();
	rc = fzn_rpc_people(&c, people, MANY, &count, &total);
	said("people", rc, count);
	n = 0;
	start();
	rc = fzn_rpc_alarm_list(&c, alarm_one, &n);
	said("alarms", rc, n);
	start();
	rc = fzn_rpc_status(&c, &status);
	said("status", rc, (size_t)status.outbox_held);
	start();
	rc = fzn_rpc_delivery_list(&c, &owed);
	said("delivery", rc, owed.count);
	free(unread);
	free(newest);
	free(mail);
	free(people);
	return failed ? 1 : 0;
}
