#include "persist_view.h"
#include "plain_label.h"

#include <QFontDatabase>
#include <QFormLayout>
#include <QLabel>

/* Column width for the slot's own name, fixed so the verdicts line up in the
 * string rather than in a layout. `gui/link_view.cpp` has the argument. */
#define COL_SLOT 30

static QString column(const QString &text)
{
	/* LEFT-ALIGNED AND NEVER TRUNCATED. A slot name cut to fit names a
	 * different slot, so one too wide pushes the row out instead. */
	return text.leftJustified(COL_SLOT, QLatin1Char(' '));
}

/* A short label for the row's left column. The printer's own words are a
 * sentence fragment -- "this host's trust anchor" -- which reads well inside
 * a line and badly as a column, so the column gets its own spelling and the
 * verdict beside it is the printer's, unaltered. */
static QString slot_label(fzn_persist_slot_t slot)
{
	switch (slot) {
	case FZN_PERSIST_TRUST:
		return QStringLiteral("trust anchor");
	case FZN_PERSIST_OWN_PREKEY:
		return QStringLiteral("own prekey");
	case FZN_PERSIST_PEER:
		return QStringLiteral("pinned peer");
	case FZN_PERSIST_SEND_CHAIN:
		return QStringLiteral("send chain");
	case FZN_PERSIST_RECV_CHAIN:
		return QStringLiteral("receive chain");
	case FZN_PERSIST_NODE_PEER:
		return QStringLiteral("served peer");
	case FZN_PERSIST_OWN_IDENTITY:
		return QStringLiteral("own identity");
	case FZN_PERSIST_PAIRED_NODE:
		return QStringLiteral("paired node");
	case FZN_PERSIST_ISSUED_REVOCATION:
		return QStringLiteral("issued revocation");
	case FZN_PERSIST_VOTE:
		return QStringLiteral("learned vote");
	case FZN_PERSIST_VOTE_KEPT:
		return QStringLiteral("vote beside the one in force");
	case FZN_PERSIST_ROOT_CHANGE:
		return QStringLiteral("root change");
	case FZN_PERSIST_OWN_ROOT:
		return QStringLiteral("own root key");
	case FZN_PERSIST_ADMIN_CONFIRM:
		return QStringLiteral("admin confirmation");
	case FZN_PERSIST_OWN_ADMIN:
		return QStringLiteral("own admin chain");
	case FZN_PERSIST_NOTE:
		return QStringLiteral("note record");
	case FZN_PERSIST_NOTE_PURGE:
		return QStringLiteral("note purge");
	case FZN_PERSIST_NOTE_PURGE_HOSTS:
		return QStringLiteral("note purge's hosts");
	case FZN_PERSIST_NOTE_PARTNER:
		return QStringLiteral("notes partner");
	case FZN_PERSIST_CONTACT:
		return QStringLiteral("contact");
	case FZN_PERSIST_NOTE_SHARE:
		return QStringLiteral("note share");
	case FZN_PERSIST_SHARED_NOTE:
		return QStringLiteral("shared note");
	case FZN_PERSIST_RECEIVED_SHARE:
		return QStringLiteral("received share");
	case FZN_PERSIST_LOG_RULE:
		return QStringLiteral("log rule");
	case FZN_PERSIST_ADMIN_RETENTION:
		return QStringLiteral("admin retention rule");
	case FZN_PERSIST_ROSTER:
		return QStringLiteral("roster record");
	case FZN_PERSIST_FILE_SHARE:
		return QStringLiteral("file share");
	case FZN_PERSIST_SUCCESSION:
		return QStringLiteral("key succession");
	case FZN_PERSIST_NOTE_PURGED:
		return QStringLiteral("purged note");
	case FZN_PERSIST_NOTE_WRAP:
		return QStringLiteral("note wrapping key");
	case FZN_PERSIST_OP_BYTES:
		return QStringLiteral("operation bytes");
	case FZN_PERSIST_CONVERSATION_KEY:
		return QStringLiteral("conversation key");
	case FZN_PERSIST_MESSAGE_STATE:
		return QStringLiteral("message mark");
	case FZN_PERSIST_MESSAGE_INDEX:
		return QStringLiteral("message index");
	case FZN_PERSIST_MESSAGE_LINE:
		return QStringLiteral("message line");
	case FZN_PERSIST_SETTING:
		return QStringLiteral("setting");
	case FZN_PERSIST_GRANT:
		return QStringLiteral("grant");
	case FZN_PERSIST_JOURNAL_SPINE:
		return QStringLiteral("journal spine");
	case FZN_PERSIST_JOURNAL_BASE:
		return QStringLiteral("journal base");
	case FZN_PERSIST_BUCKET:
		return QStringLiteral("bucket");
	case FZN_PERSIST_BUCKET_IDS:
		return QStringLiteral("bucket ids");
	case FZN_PERSIST_BUCKET_ITEM:
		return QStringLiteral("bucket item");
	case FZN_PERSIST_SIBLING_PREKEY:
		return QStringLiteral("sibling prekey");
	case FZN_PERSIST_NOTE_HISTORY:
		return QStringLiteral("note history");
	case FZN_PERSIST_HOST_HEARD:
		return QStringLiteral("host heard");
	case FZN_PERSIST_LAST_WAY:
		return QStringLiteral("last way");
	case FZN_PERSIST_PERSON_PICTURE:
		return QStringLiteral("person picture");
	case FZN_PERSIST_GROUP_PICTURE:
		return QStringLiteral("group picture");
	case FZN_PERSIST_ROUTING:
		return QStringLiteral("routing");
	case FZN_PERSIST_CONTACT_DEVICE:
		return QStringLiteral("contact device");
	case FZN_PERSIST_CONTACT_REQUEST:
		return QStringLiteral("contact request");
	case FZN_PERSIST_CONTACT_ASKED:
		return QStringLiteral("contact asked");
	case FZN_PERSIST_GROUP_ACT:
		return QStringLiteral("group act");
	case FZN_PERSIST_GROUP:
		return QStringLiteral("group");
	case FZN_PERSIST_GROUP_LABEL:
		return QStringLiteral("group label");
	case FZN_PERSIST_GROUP_EPOCH:
		return QStringLiteral("group epoch");
	case FZN_PERSIST_GROUP_LINE:
		return QStringLiteral("group line");
	case FZN_PERSIST_GROUP_LINE_HEAD:
		return QStringLiteral("group line head");
	case FZN_PERSIST_GROUP_LINE_SENDER:
		return QStringLiteral("group line sender");
	case FZN_PERSIST_GROUP_LINE_WATER:
		return QStringLiteral("group line water");
	case FZN_PERSIST_STREAM_RECORD:
		return QStringLiteral("stream record");
	case FZN_PERSIST_STREAM_HEAD:
		return QStringLiteral("stream head");
	case FZN_PERSIST_STREAM_GRANT:
		return QStringLiteral("stream grant");
	case FZN_PERSIST_FILE_REF:
		return QStringLiteral("file reference");
	case FZN_PERSIST_ROOT_AT:
		return QStringLiteral("root's address");
	case FZN_PERSIST_CONTACT_REVOCATION:
		return QStringLiteral("contact revocation");
	case FZN_PERSIST_CONTACT_ESTATE:
		return QStringLiteral("contact estate");
	case FZN_PERSIST_FILE_HOLD:
		return QStringLiteral("file hold");
	case FZN_PERSIST_ATTACHMENT:
		return QStringLiteral("attachment");
	case FZN_PERSIST_CONTACT_REFUSED:
		return QStringLiteral("refused request");
	case FZN_PERSIST_STAGE:
		return QStringLiteral("staged change");
	case FZN_PERSIST_GROUP_LOST:
		return QStringLiteral("group act lost to a fork");
	case FZN_PERSIST_HOST_UNLINKED:
		return QStringLiteral("unlinked host");
	case FZN_PERSIST_LOST:
		return QStringLiteral("marked lost");
	case FZN_PERSIST_DOOR:
		return QStringLiteral("visitors' code");
	case FZN_PERSIST_TRUSTED:
		return QStringLiteral("who is in charge");
	case FZN_PERSIST_POWER:
		return QStringLiteral("who had a say");
	case FZN_PERSIST_VISITED:
		return QStringLiteral("machine logged in at");
	case FZN_PERSIST_DRAFT:
		return QStringLiteral("typed and not sent");
	case FZN_PERSIST_CONTACT_HEARD:
		return QStringLiteral("contact device taken out, asked still");
	case FZN_PERSIST_LINE_FROM:
		return QStringLiteral("line filed, the device it came from");
	case FZN_PERSIST_MESSAGE_LETGO:
		return QStringLiteral("conversation cleared, or line let go");
	case FZN_PERSIST_RING_REFUSED:
		return QStringLiteral("a device this one rings for no more");
	case FZN_PERSIST_MESSAGE_SLIP:
		return QStringLiteral("line kept");
	case FZN_PERSIST_NOTE_ASKED:
		return QStringLiteral("item ticked or added in another's list");
	case FZN_PERSIST_RULE_LOAD:
		return QStringLiteral("a rule's load, by the hour");
	case FZN_PERSIST_PERSON_NAME:
		return QStringLiteral("what a person calls themselves");
	case FZN_PERSIST_GROUP_CODE:
		return QStringLiteral("a code that lets people into a group");
	case FZN_PERSIST_GROUP_JOIN:
		return QStringLiteral("a group asked to join by a code");
	case FZN_PERSIST_CONTACT_MEET:
		return QStringLiteral("somebody a contact introduced");
	}
	/* NO `default:` ABOVE, so a slot added to persist.h draws a -Wswitch
	 * warning here -- once, in the build after persist.h changes, and not
	 * again while the object is current. Nine slots, 28 to 36, went
	 * unlabelled that way; persist_view_test now walks every slot and
	 * fails on this. */
	return QStringLiteral("unknown slot");
}

fzn_persist_view::fzn_persist_view(QWidget *parent)
        : QWidget(parent), state_(NOTHING), missing_(0u), summary_(fzn_plain_label(this)),
          rows_(fzn_plain_label(this))
{
	QFormLayout *form = new QFormLayout(this);

	form->addRow(QStringLiteral("Recovered"), summary_);
	form->addRow(QStringLiteral("Stored state"), rows_);

	summary_->setWordWrap(true);
	/* THE ROWS MUST NOT WRAP. Their alignment is in the string, and a
	 * wrapped row folds one slot's verdict under another's name. */
	rows_->setWordWrap(false);
	rows_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));

	show_slots(nullptr, 0u);
}

void fzn_persist_view::show_slots(const fzn_persist_view_row *rows, size_t count)
{
	QString drawn;
	size_t i;
	size_t read_back = 0u;
	size_t fresh = 0u;

	state_ = NOTHING;
	missing_ = 0u;

	if (!rows || !count) {
		summary_->setText(QStringLiteral("nothing was read"));
		rows_->setText(QString());
		return;
	}

	for (i = 0; i < count; i++) {
		char line[FZN_PERSIST_PRINT_MAX];
		size_t len = 0u;
		fzn_persist_line_t said = FZN_PERSIST_LINE_NONE;

		if (fzn_persist_print(rows[i].slot, rows[i].err, rows[i].had_stored, line,
		                      sizeof(line), &len, &said) != FZN_PERSIST_OK)
			continue;

		/*
		 * THE THREE OUTCOMES THAT ARE NOT LOSSES, counted apart. A slot
		 * read back and a slot that was never written are both fine and
		 * they are not the same fine, which is why the summary can tell
		 * a first run from a recovery.
		 */
		if (said == FZN_PERSIST_LINE_LOADED)
			read_back++;
		else if (said == FZN_PERSIST_LINE_FRESH)
			fresh++;
		else if (said != FZN_PERSIST_LINE_NONE)
			missing_++;

		if (i > 0u)
			drawn += QLatin1Char('\n');
		drawn += column(slot_label(rows[i].slot))
		         + QString::fromLatin1(line).trimmed();
	}

	rows_->setText(drawn);

	/*
	 * THE WORST ROW DECIDES. A person scanning five lines reads the first
	 * sentence and stops, so one loss among four recoveries has to be what
	 * the first sentence is about.
	 */
	if (missing_ > 0u) {
		state_ = INCOMPLETE;
		summary_->setText(QStringLiteral("%1 of %2 did not come back -- the rows "
		                                 "below say which and why")
		                          .arg(missing_)
		                          .arg(count));
	} else if (read_back == 0u) {
		/* NOTHING STORED ANYWHERE AND NOTHING LOST: a first run, which
		 * is the most common startup there is and must not read as a
		 * partial recovery. */
		state_ = FRESH;
		summary_->setText(QStringLiteral("nothing had been stored yet, which is a "
		                                 "first run rather than a loss"));
	} else {
		state_ = RECOVERED;
		summary_->setText(QStringLiteral("%1 of %2 read back, and nothing is "
		                                 "missing")
		                          .arg(read_back)
		                          .arg(count));
	}
}

fzn_persist_view::state fzn_persist_view::shown_state() const
{
	return state_;
}

QString fzn_persist_view::summary_text() const
{
	return summary_->text();
}

QString fzn_persist_view::rows_text() const
{
	return rows_->text();
}

size_t fzn_persist_view::missing() const
{
	return missing_;
}
