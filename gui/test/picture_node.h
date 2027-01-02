/* A NODE THAT HAS PEOPLE'S PICTURES, answered by a test, sec 2225: `add` one, `answer` given to
 * a view's answer_binary. Asked on a thread of the view's, so what it holds is behind a lock. */
#ifndef FZN_GUI_TEST_PICTURE_NODE_H
#define FZN_GUI_TEST_PICTURE_NODE_H

extern "C" {
#include "../../wire/status.h"
#include "../../wire/cmd.h"
#include "../../wire/generated/contacts_local.h"
#include "../../wire/generated/contacts_local_build.h"
#include "../../local/rpc.h"
}

#include <QBuffer>
#include <QByteArray>
#include <QColor>
#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QCoreApplication>
#include <QImage>
#include <QMap>
#include <QMutex>
#include <QMutexLocker>
#include <QThread>

#include <cstring>
#include <functional>

struct picture_node {
	QMutex lock;
	QMap<QByteArray, QByteArray> of; /* bytes by key */
	QByteArray given;
	QByteArray member_asked; /* the last member ask, its body */
	QMap<QByteArray, QByteArray> with; /* a group's name by who shares it, sec 2266 */
	QMap<QByteArray, QByteArray> called; /* what people call themselves by key, sec 2267 */
	QMap<QByteArray, QByteArray> met;  /* who introduced a requester, by the requester's key, sec 2284 */
	QByteArray meet_asked;             /* the last asking of somebody introduced, its body */
	QByteArray asked_again; /* the last one asked anew, sec 2337, its body */
	QMap<QByteArray, QByteArray> blocked; /* who is, what they were called, sec 2293 */
	int lists = 0, gets = 0;
	bool old = false;    /* a node of before pictures */
	bool refuses = false;
	bool on_window = false; /* asked on the window's thread */

	void add(const QByteArray &key, const QByteArray &bytes)
	{
		QMutexLocker hold(&lock);

		if (bytes.isEmpty())
			of.remove(key);
		else
			of.insert(key, bytes);
	}
	void call(const QByteArray &key, const QByteArray &name)
	{
		QMutexLocker hold(&lock);

		if (name.isEmpty())
			called.remove(key);
		else
			called.insert(key, name);
	}
	QByteArray at(const QByteArray &key)
	{
		QMutexLocker hold(&lock);

		return of.value(key);
	}

	static int answer(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
	{
		auto *n = static_cast<picture_node *>(ctx);
		QMutexLocker hold(&n->lock);
		static uint8_t body[8400], out[8420];
		uint32_t body_len = 0, out_len = 0;
		fzn_status_t code = FZN_STATUS_OK;
		size_t used = 0;
		const auto put = [&](const uint8_t *m, size_t size) {
			if (used + 2u + size > cap)
				return;
			reply[used++] = (uint8_t)(size >> 8);
			reply[used++] = (uint8_t)size;
			memcpy(reply + used, m, size);
			used += size;
		};
		const auto hash = [](const QByteArray &b) { return QCryptographicHash::hash(b, QCryptographicHash::Sha256); };

		if (QThread::currentThread() == QCoreApplication::instance()->thread())
			n->on_window = true;
		if (n->old || len < 2u || msg[0] != FZN_CMD_CONTACTS) {
			code = FZN_STATUS_MALFORMED;
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_PICTURES) {
			n->lists++;
			for (auto it = n->of.constBegin(); it != n->of.constEnd(); ++it)
				if (fzn_contacts_local_picture_row_build(body, sizeof body, (const uint8_t *)it.key().constData(), 1u,
				                                         (const uint8_t *)hash(it.value()).constData(),
				                                         (uint16_t)it.value().size(), &body_len)
				            == SITU_OK
				    && fzn_contacts_local_message_build_picture_row(out, sizeof out, FZN_CMD_CONTACTS, body, body_len, &out_len)
				               == SITU_OK)
					put(out, out_len);
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_PICTURE && len >= 34u) {
			const QByteArray b = n->of.value(QByteArray((const char *)msg + 2, 32));

			n->gets++;
			for (int from = 0; from < b.size(); from += 8000)
				if (fzn_contacts_local_picture_part_build(body, sizeof body, (const uint8_t *)hash(b).constData(),
				                                          (uint16_t)b.size(), (uint16_t)from,
				                                          (const uint8_t *)b.constData() + from,
				                                          (uint32_t)qMin(8000, (int)b.size() - from), &body_len)
				            == SITU_OK
				    && fzn_contacts_local_message_build_picture_part(out, sizeof out, FZN_CMD_CONTACTS, body, body_len, &out_len)
				               == SITU_OK)
					put(out, out_len);
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_PICTURE_SET && len > 22u) {
			const int total = msg[18] << 8 | msg[19], from = msg[20] << 8 | msg[21];

			if (n->refuses) {
				code = FZN_STATUS_DENIED;
			} else {
				if (!from)
					n->given.clear();
				n->given += QByteArray((const char *)msg + 22, (int)len - 22);
				if (n->given.size() == total)
					n->of.insert(QByteArray(32, '\0'), n->given);
			}
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_GROUP_PICTURE_SET && len > 54u) {
			const int total = msg[50] << 8 | msg[51], from = msg[52] << 8 | msg[53];

			if (n->refuses) {
				code = FZN_STATUS_DENIED;
			} else {
				if (!from)
					n->given.clear();
				n->given += QByteArray((const char *)msg + 54, (int)len - 54);
				if (n->given.size() == total)
					n->of.insert(QByteArray((const char *)msg + 2, 32), n->given);
			}
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_GROUP_PICTURE_CLEAR && len == 34u) {
			n->of.remove(QByteArray((const char *)msg + 2, 32));
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_MEMBER_ASK && len > 66u) {
			n->member_asked = QByteArray((const char *)msg + 2, (int)len - 2);
			code = n->refuses ? FZN_STATUS_ERROR : FZN_STATUS_OK;
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_MEET_ASK && len > 52u) {
			n->meet_asked = QByteArray((const char *)msg + 2, (int)len - 2);
			code = n->refuses ? FZN_STATUS_DENIED : FZN_STATUS_OK;
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_MEET_BY && len == 34u) {
			const QByteArray by = n->met.value(QByteArray((const char *)msg + 2, 32));

			if (by.size() == 32
			    && fzn_contacts_local_message_build_meet_by_row(out, sizeof out, FZN_CMD_CONTACTS, (const uint8_t *)by.constData(), 32u,
			                                                    &out_len)
			               == SITU_OK)
				put(out, out_len);
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_GROUPS_WITH && len == 34u) {
			const QByteArray name = n->with.value(QByteArray((const char *)msg + 2, 32));

			if (!name.isEmpty()
			    && fzn_contacts_local_group_with_build(body, sizeof body, msg + 2, (const uint8_t *)name.constData(),
			                                           (uint32_t)name.size(), &body_len)
			               == SITU_OK
			    && fzn_contacts_local_message_build_group_with(out, sizeof out, FZN_CMD_CONTACTS, body, body_len, &out_len)
			               == SITU_OK)
				put(out, out_len);
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_NAMES) {
			for (auto it = n->called.constBegin(); it != n->called.constEnd(); ++it)
				if (fzn_contacts_local_name_row_build(body, sizeof body, (const uint8_t *)it.key().constData(),
				                                      (const uint8_t *)it.value().constData(), (uint32_t)it.value().size(), &body_len)
				            == SITU_OK
				    && fzn_contacts_local_message_build_name_row(out, sizeof out, FZN_CMD_CONTACTS, body, body_len, &out_len)
				               == SITU_OK)
					put(out, out_len);
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_NAME_SET && len > 2u) {
			if (n->refuses)
				code = FZN_STATUS_ERROR;
			else if (msg[2])
				n->called.insert(QByteArray(32, '\0'), QByteArray((const char *)msg + 3, msg[2]));
			else
				n->called.remove(QByteArray(32, '\0'));
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_ASK_AGAIN && len > 35u) {
			n->asked_again = QByteArray((const char *)msg + 2, (int)len - 2);
			code = n->refuses ? FZN_STATUS_ERROR : FZN_STATUS_OK;
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_BLOCK && len == 35u) {
			const QByteArray key((const char *)msg + 2, 32);

			if (n->refuses)
				code = FZN_STATUS_DENIED;
			else if (msg[34])
				n->blocked.insert(key, n->called.value(key));
			else
				n->blocked.remove(key);
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_BLOCKED) {
			for (auto it = n->blocked.constBegin(); it != n->blocked.constEnd(); ++it)
				if (fzn_contacts_local_blocked_row_build(body, sizeof body, (const uint8_t *)it.key().constData(), 1u,
				                                         (const uint8_t *)it.value().constData(), (uint32_t)it.value().size(), &body_len)
				            == SITU_OK
				    && fzn_contacts_local_message_build_blocked_row(out, sizeof out, FZN_CMD_CONTACTS, body, body_len, &out_len)
				               == SITU_OK)
					put(out, out_len);
		} else if (msg[1] == FZN_CONTACTS_LOCAL_OP_PICTURE_CLEAR) {
			n->of.remove(QByteArray(32, '\0'));
		} else {
			code = FZN_STATUS_MALFORMED;
		}
		uint8_t s[FZN_STATUS_LEN_MAX];
		put(s, fzn_status_write(s, sizeof s, code, code ? "not kept here" : NULL));
		*reply_len = used;
		return FZN_RPC_OK;
	}
};

/* A PICTURE of one colour with a lighter left half, `side` by `side`, as a PNG. */
static inline QByteArray picture_bytes(const QColor &of, int side = 64)
{
	QImage i(side, side, QImage::Format_RGB32);
	QByteArray out;
	QBuffer to(&out);

	for (int y = 0; y < side; y++)
		for (int x = 0; x < side; x++)
			i.setPixelColor(x, y, x < side / 2 ? of.lighter(130) : of);
	to.open(QIODevice::WriteOnly);
	(void)i.save(&to, "PNG");
	return out;
}

/* EVENTS TAKEN until `is`, or five seconds. */
static inline bool picture_until(const std::function<bool()> &is)
{
	QElapsedTimer t;

	t.start();
	while (!is() && t.elapsed() < 5000) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
		QThread::msleep(2);
	}
	return is();
}

#endif /* FZN_GUI_TEST_PICTURE_NODE_H */
