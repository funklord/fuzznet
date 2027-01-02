/*
 * A FILE TAKEN INTO THE NODE A STEP AT A TIME, for a view's long work (sec
 * 1710): a phone's picked file copied to a staged file a chunk a step (sec
 * 1532), its put begun in the node's queue and asked after by its id (secs
 * 1707, 1709) -- or, a node without the queue, put in one request. Each
 * `step()` is short and answers as fzn_long_work's steps do; once it says
 * FZN_WORK_DONE, `ok()` says whether the file was taken and `added()` is its
 * reference, or `why()` why not. `said()` is how far it has got, for the
 * view to show; `cancel()` takes a put running in the node out again. The
 * staged copy lives as long as the steps do.
 */
#ifndef FZN_GUI_FILE_STEPS_H
#define FZN_GUI_FILE_STEPS_H

#include "long_work.h"
#include "sent_copy.h"
#include "size_words.h"
#include "staged_file.h"
#include "own_way.h"

extern "C" {
#include "../local/rpc.h"
#include "../local/rpc_err.h"
}

#include <QCoreApplication>
#include <QFile>
#include <QString>
#include <QTemporaryFile>

#include <memory>
#include <string.h>

/* The staged copy taken a chunk a step: 4 MiB, some milliseconds. */
#define FZN_FILE_STEPS_CHUNK (4 << 20)

class fzn_file_add_steps {
public:
	/* `for_people`: to be sent to somebody, so a picture or a video goes
	 * without where it was taken, and a photograph smaller (sec 1773). */
	fzn_file_add_steps(fzn_rpc_t *c, const QString &path, const char *staged_what, bool for_people = false)
	        : m_c(c), m_path(path), m_name(qtkit_picked_name(path)), m_what(staged_what), m_for_people(for_people)
	{
		memset(&m_added, 0, sizeof(m_added));
	}

	int step()
	{
		fzn_rpc_blob_add_progress_t p;

		switch (m_phase) {
		case 0: /* A PICKED FILE, its copy staged; any other read where it is. */
			if (!fzn_picked_uri(m_path)) {
				m_at = m_path.toUtf8();
				m_phase = m_for_people ? 5 : 2;
				return FZN_WORK_MORE;
			}
			m_from.reset(new QFile(m_path));
			m_staged.reset(new QTemporaryFile(fzn_staged_template(m_what)));
			if (!fzn_open_picked(*m_from, QIODevice::ReadOnly) || !m_staged->open())
				return fail(tr("%1 could not be read.").arg(fzn_own_way(m_name)));
			m_phase = 1;
			return FZN_WORK_MORE;
		case 1: { /* THE COPY, a chunk a step. */
			const QByteArray chunk = m_from->read(FZN_FILE_STEPS_CHUNK);
			if (!chunk.isEmpty() && m_staged->write(chunk) != chunk.size())
				return fail(tr("%1 could not be copied.").arg(fzn_own_way(m_name)));
			if (!chunk.isEmpty() && !m_from->atEnd()) {
				m_said = tr("Copying %1: %2...").arg(fzn_own_way(m_name), fzn_size_words((uint64_t)m_staged->size()));
				return FZN_WORK_MORE;
			}
			if (!m_staged->flush())
				return fail(tr("%1 could not be copied.").arg(fzn_own_way(m_name)));
			m_from.reset();
			m_at = m_staged->fileName().toUtf8();
			m_phase = m_for_people ? 5 : 2;
			return FZN_WORK_MORE;
		}
		case 2: /* BEGUN in the node's queue -- or, a node without one, put. */
			if (fzn_rpc_blob_add_begin(m_c, m_at.constData(), (size_t)m_at.size(), FZN_RPC_BLOB_TIER_PRIVATE, &m_id)
			    == FZN_RPC_OK) {
				m_phase = 3;
				return FZN_WORK_WAIT;
			}
			if (fzn_rpc_blob_add(m_c, m_at.constData(), (size_t)m_at.size(), FZN_RPC_BLOB_TIER_PRIVATE, &m_added)
			    != FZN_RPC_OK)
				return fail(QString::fromUtf8(m_c->error));
			return finish();
		case 5: { /* MADE READY, off this thread. */
			fzn_rpc_config_get_resp_t whole;
			memset(&whole, 0, sizeof whole);
			const bool as_is = fzn_rpc_config_get(m_c, "message.pictures-whole", 22, &whole) == FZN_RPC_OK
			                   && whole.value_len == 2 && !memcmp(whole.value, "on", 2);
			m_ready.reset(new fzn_sent_copy_job(QString::fromUtf8(m_at), as_is));
			m_said = tr("Making %1 ready...").arg(fzn_own_way(m_name));
			m_phase = 6;
			return FZN_WORK_MORE;
		}
		case 6:
			if (!m_ready->done())
				return FZN_WORK_WAIT;
			if (!m_ready->copy().why.isEmpty())
				return fail(m_ready->copy().why);
			if (m_ready->copy().made)
				m_at = m_ready->copy().made->fileName().toUtf8();
			m_phase = 2;
			return FZN_WORK_MORE;
		default: /* ASKED AFTER until done, its place or how far said. */
			if (fzn_rpc_blob_add_poll(m_c, m_id, &p) != FZN_RPC_OK)
				return fail(QString::fromUtf8(m_c->error));
			if (p.state == FZN_RPC_BLOB_ADD_DONE) {
				m_added = p.added;
				return finish();
			}
			if (p.state == FZN_RPC_BLOB_ADD_FAILED)
				return fail(QString::fromUtf8(p.why));
			if (p.state != FZN_RPC_BLOB_ADD_RUNNING && p.state != FZN_RPC_BLOB_ADD_QUEUED)
				return fail(tr("the node let it go before it was taken"));
			m_said = p.state == FZN_RPC_BLOB_ADD_QUEUED
			                 ? tr("Taking %1: waiting, %2 in line...").arg(fzn_own_way(m_name)).arg(p.place)
			                 : tr("Taking %1: %2%...").arg(fzn_own_way(m_name)).arg(p.total ? p.done * 100u / p.total : 0u);
			return FZN_WORK_WAIT;
		}
	}

	/* A put running in the node taken out again; the staged copy goes with
	 * these steps. */
	void cancel()
	{
		if (m_phase == 3 && !m_ok && m_id)
			(void)fzn_rpc_blob_add_cancel(m_c, m_id);
	}

	bool ok() const { return m_ok; }
	const fzn_rpc_blob_add_resp_t &added() const { return m_added; }
	/* ROOT, KEY AND LENGTH as the 72 bytes a reference is: the length big-
	 * endian, as its hex is written. */
	QByteArray ref() const
	{
		char length[8];

		for (int i = 0; i < 8; i++)
			length[i] = (char)(m_added.byte_len >> (56 - 8 * i));
		return QByteArray((const char *)m_added.root, 32) + QByteArray((const char *)m_added.key, 32)
		       + QByteArray(length, 8);
	}
	QString why() const { return m_why; }
	QString said() const { return m_said; }
	QString name() const { return m_name; }
	/* What was done to it on the way, for the line that says it went: empty, or
	 * "made smaller, without where it was taken". */
	QString made() const
	{
		if (!m_ready || !m_ready->done())
			return QString();
		const fzn_sent_copy &c = m_ready->copy();
		return c.smaller ? tr("made smaller, without where it was taken")
		       : c.placeless ? tr("without where it was taken")
		                     : QString();
	}

private:
	static QString tr(const char *text) { return QCoreApplication::translate("fzn_file_add_steps", text); }

	int fail(const QString &why)
	{
		m_why = why.isEmpty() ? tr("the node did not answer") : why;
		m_phase = 4;
		return FZN_WORK_DONE;
	}

	int finish()
	{
		m_ok = true;
		m_phase = 4;
		return FZN_WORK_DONE;
	}

	fzn_rpc_t *m_c;
	QString m_path, m_name, m_why, m_said;
	const char *m_what;
	std::unique_ptr<QFile> m_from;
	std::unique_ptr<QTemporaryFile> m_staged;
	QByteArray m_at;
	bool m_for_people;
	std::unique_ptr<fzn_sent_copy_job> m_ready;
	uint64_t m_id = 0;
	int m_phase = 0;
	bool m_ok = false;
	fzn_rpc_blob_add_resp_t m_added;
};

#endif /* FZN_GUI_FILE_STEPS_H */
