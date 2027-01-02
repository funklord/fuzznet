/* A conversation with one contact, as a widget: gui/conversation_view.h, sec 1126. */
#include "fade_words.h"
#include "pin_bar.h"
#include "face.h"
#include "conversation_view.h"
#include "tab_as_read.h"
#include "type_here.h"
#include <qtkit/qtkit_flow_layout.h>
#include <qtkit/qtkit_style.h>
#include <qtkit/qtkit_field.h>
#include <qtkit/qtkit_announce.h>
#include "conversation_name.h"
#include "allow_way.h"
#include "compact.h"
#include "call_going.h"
#include "check_view.h"
#include "count_words.h"
#include "day_words.h"
#include "found_words.h"
#include "contrast.h"
#include "draft_keeper.h"
#include "file_steps.h"
#include "find_lines.h"
#include "blocked_people.h"
#include "later_lines.h"
#include "later_when.h"
#include "line_people.h"
#include "meet_view.h"
#include "poll_view.h"
#include "line_styles.h"
#include "picture_edit.h"
#include "send_on.h"
#include "space_view.h"
#include "several_lines.h"
#include "staged_bar.h"
#include "line_words.h"
#include "open_way.h"
#include "own_way.h"
#include "words_button.h"
#include "conversation_export.h"
#include "long_work.h"
#include "picture_load.h"
#include "line_pieces.h"
#include "name_list.h"
#include "hush.h"
#include "voice_message.h"
#include "voice_strip.h"
#include "voice_words.h"
#include "staged_file.h"
#include "staged_kept.h"
#include "plain_label.h"
#include "menu_exec.h"
#include <qtkit/qtkit_finger.h>
#include <qtkit/qtkit_sheet.h>
#include "phone_layout.h"
#include "metered_notice.h"
#include "notice_line.h"
#include "size_words.h"
#include "sticker_picker_view.h"

#include "rpc_ask.h"
#include "sticker_render.h"
#include "hidden_file_words.h"

extern "C" {
#include "../local/rpc_encoding.h"
#include "../messages/attachment.h"
#include "../messages/names.h"
#include "../messages/reply.h"
#include "../hex/hex.h"
#include "../sticker/pack.h"
}

#include <algorithm>
#include <array>
#include <memory>

#include <QByteArray>
#include <QDateTime>
#include <QPointer>
#include <QTemporaryFile>
#include <QStandardPaths>
#include <QFileInfo>
#include <QFile>
#include <QDir>
#include <QElapsedTimer>
#include <QTemporaryDir>
#include <QFileDialog>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHash>
#include <QMenu>
#include <QApplication>
#include <QThread>
#include <QDropEvent>
#include <QDragEnterEvent>
#include <QMimeData>
#include <QClipboard>
#include <QDesktopServices>
#include <QRegularExpression>
#include <QUrl>
#include <QMouseEvent>
#include <QKeyEvent>
#include <QSignalBlocker>
#include <QTextLayout>
#include <QtMath>
#include <QSet>
#include <QShortcut>
#include <QMap>
#include <QVector>
#include <QIcon>
#include <QImage>
#include <QPixmap>
#include <QLabel>
#include <QMovie>
#include <QBuffer>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QPainter>
#include <QPushButton>
#include <QScrollBar>
#include <QResizeEvent>
#include <QStyledItemDelegate>
#include <QTimer>
#include <QVBoxLayout>

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* A FILE LINE'S ITEM carries the reference it names, to fetch and save by. */
#define ROLE_FILE (Qt::UserRole)
/* A sticker line's pack word (144 hex) and id, "PACK ID"; and whether
 * the line came in. */
#define ROLE_STICKER (Qt::UserRole + 1)
/* Seconds plus one where another says how long lines stay, sec 2160; none, nothing. */
#define ROLE_FADE (Qt::UserRole + 60)
/* Whether this user keeps the line, sec 2185. */
#define ROLE_KEPT (Qt::UserRole + 61)
/* Whether the line is a poll, sec 2272. */
#define ROLE_POLL (Qt::UserRole + 62)
/* A LINE THAT INTRODUCES SOMEBODY, sec 2284. */
#define ROLE_PERSON (Qt::UserRole + 63)
/* A GROUP'S LINE of somebody blocked, its words not shown (sec 2293). */
#define ROLE_BLOCKED (Qt::UserRole + 64)
/* WHO WROTE a line that came in a group, as the group's listing names them, and as the line says. */
#define ROLE_WRITER (Qt::UserRole + 65)
#define ROLE_WRITER_SAID (Qt::UserRole + 66)
#define ROLE_WRITER_KEY (Qt::UserRole + 67) /* theirs, sec 2411; empty from a node that does not say */
#define ROLE_IN (Qt::UserRole + 2)
/* A LINE'S PARTS FOR A BUBBLE, sec 1241: what it says -- with who said it,
 * for a group member's -- and when, with where this user's has got to. */
#define ROLE_BODY (Qt::UserRole + 3)
#define ROLE_META (Qt::UserRole + 4)
/* WHEN IT HAPPENED, seconds since 1970, to place a call among the lines by
 * (sec 1255); and whether the row is a call rather than a line. */
#define ROLE_AT (Qt::UserRole + 5)
#define ROLE_CALL (Qt::UserRole + 6)
/* THE LINE'S ID, what a reply or a reaction names it by (sec 1282). */
#define ROLE_ID (Qt::UserRole + 7)
/* TAKEN BACK BY ITS SENDER, sec 1284. */
#define ROLE_UNSENT (Qt::UserRole + 8)
/* A STICKER'S WORDS, the sender's, for a message or name sticker (sec 1295). */
#define ROLE_STICKER_TEXT (Qt::UserRole + 9)
/* THIS USER HAS A REACTION ON IT standing, so one can be taken back: offered
 * on every line, it took back what was never given (fuzzypickles' walk,
 * 20261224T0251Z). */
#define ROLE_REACTED (Qt::UserRole + 10)
/* Whether anybody has reacted to it, sec 2157. */
#define ROLE_REACTIONS (Qt::UserRole + 47)
/* SENT IN THIS USER'S NAME FROM A DEVICE THEY TOOK OUT, told back by the contact (sec 2043):
 * not theirs, so neither changed nor taken back as theirs. */
#define ROLE_TAKEN_OUT (Qt::UserRole + 11)
/* WHAT A LINE IS, sec 1765, as it was sent but for what it answers: to copy or
 * send on. Empty for one taken back. */
#define ROLE_RAW (Qt::UserRole + 42)

/* WHAT STANDS OVER A LINE, sec 2154: its day where it is the first of it, and
 * that the unread begin there. */
#define ROLE_DAY (Qt::UserRole + 45)
#define ROLE_UNREAD (Qt::UserRole + 46)
/* WHERE A LINE'S OWN WORDS BEGIN in its row and in its bubble, sec 2273: what emphasis is read
 * in. Invalid for what is no words of somebody's -- a call, a file's name, a sticker. */
#define ROLE_ROW_WORDS (Qt::UserRole + 48)
#define ROLE_BODY_WORDS (Qt::UserRole + 49)
/* HOW MUCH OF A ROW is when, who and what, before where it has got to. */
#define ROLE_ROW_SAYS (Qt::UserRole + 50)
/* A VOICE MESSAGE NOBODY HAS LISTENED TO YET, sec 2360: the line in bold, and it says so. */
#define ROLE_UNHEARD (Qt::UserRole + 67)

/* A PICTURE'S SIZE AS DRAWN, sec 1767, in the view's own pixels. */
#define ROLE_PICTURE (Qt::UserRole + 43)
/* WHAT IS SAID OF IT after its words, sec 1999, once: too large, damaged, moving. */
#define ROLE_PICTURE_SAID (Qt::UserRole + 44)
#define PICTURE_PX 240
/* A picture fetched without being asked for is said to be no larger. */
#define FZN_PICTURE_FETCH_MAX (8u * 1024u * 1024u)
/* HOW OFTEN one on its way is looked for, and for how long. */
#define PICTURE_LOOK_MS 2000
#define PICTURE_LOOKS 150

/* A STICKER IN THE LOG, sec 1295: its main rendition at this many pixels
 * across, where the 64 px thumbnail read as an icon beside a line. */
#define STICKER_PX 128

/* A STICKER PLAYED, sec 1300: one loop in this long, a frame every so
 * often, and so many loops before it rests on its still -- the chosen
 * line's alone, by one timer for the view (sec 1151's "one frame, not a
 * player": a timer per sticker in a scrolling log burns a core). */
#define PLAY_LOOP_MS 2000
#define PLAY_FRAME_MS 40
#define PLAY_LOOPS 3

/* A LINE AS A BUBBLE ON A PHONE, sec 1241, fuzzypickles' 1700Z item 2: this
 * user's at the right, everyone else's at the left -- the other way round in a
 * program that runs to the left (sec 2370) -- each wrapped within
 * three quarters of the width, a sticker drawn inside it, the time and the
 * delivery word small beneath. A desktop keeps the log, one line a row: a
 * QListWidget of caret-form lines read as a log on both. */
class bubble_delegate : public QStyledItemDelegate {
public:
	explicit bubble_delegate(QObject *parent) : QStyledItemDelegate(parent) {}
	bool narrow = false;
	/* THE LINE FOUND AND BY WHAT, sec 2154, to mark the words in it. */
	QByteArray found;
	QString looked_for;

	/* THE ROOM OVER A LINE for its day and for where the unread begin, sec
	 * 2154: part of the line's own row, not rows of their own, which every
	 * count of the lines, a tap and a screen reader would meet as lines. */
	static int over(const QStyleOptionViewItem &option, const QModelIndex &index)
	{
		const int said = !index.data(ROLE_DAY).toString().isEmpty() + !index.data(ROLE_UNREAD).toString().isEmpty();

		return said ? said * (QFontMetrics(small(option.font)).height() + GAP) + GAP : 0;
	}

	QRect bubble(QStyleOptionViewItem option, const QModelIndex &index) const
	{
		option.rect.setTop(option.rect.top() + over(option, index));
		const int across = across_now(option);
		const int most = across * 3 / 4 - 2 * PAD;
		const QFontMetrics fm(option.font);
		const QFontMetrics fs(small(option.font));
		const QString body = index.data(ROLE_BODY).toString(), meta = index.data(ROLE_META).toString();
		const QSize text = words_size(option.font, most > 40 ? most : 40, body, styles_of(index, ROLE_BODY_WORDS, body));
		const bool icon = !index.data(Qt::DecorationRole).isNull();
		int w = text.width() > fs.horizontalAdvance(meta) ? text.width() : fs.horizontalAdvance(meta);

		const QSize art = icon ? drawn(index, most) : QSize();

		if (icon && w < art.width())
			w = art.width();
		w += 2 * PAD;
		const int h = (icon ? art.height() + GAP : 0) + text.height() + GAP + fs.height() + 2 * PAD;
		const bool at_left = index.data(ROLE_IN).toBool() == (option.direction == Qt::LeftToRight);
		const int x = at_left ? option.rect.left() + PAD : option.rect.left() + across - PAD - w;
		return QRect(x, option.rect.top() + GAP / 2, w, h);
	}

	void paint(QPainter *p, const QStyleOptionViewItem &option, const QModelIndex &index) const override
	{
		const bool marked = !looked_for.isEmpty() && index.data(ROLE_ID).toByteArray() == found;

		paint_over(p, option, index);
		if (!narrow) {
			QStyleOptionViewItem line = option;

			line.rect.setTop(line.rect.top() + over(option, index));
			const auto styles = styles_of(index, ROLE_ROW_WORDS, index.data(Qt::DisplayRole).toString());
			if (!marked && styles.isEmpty()) {
				QStyledItemDelegate::paint(p, line, index);
				return;
			}
			initStyleOption(&line, index);
			fzn_paint_found(p, line, marked ? looked_for : QString(), 0, styles);
			return;
		}
		const QRect b = bubble(option, index);
		const bool in = index.data(ROLE_IN).toBool();
		const QPalette &pal = option.palette;
		/* READ IN ANY PALETTE, a dark phone's too, sec 1755. */
		const fzn_bubble_colours colours(pal, in);

		p->save();
		p->setRenderHint(QPainter::Antialiasing, true);
		p->setPen((option.state & QStyle::State_Selected) ? QPen(pal.color(QPalette::Highlight), 2) : Qt::NoPen);
		p->setBrush(colours.fill);
		p->drawRoundedRect(b, 8, 8);
		QRect at = b.adjusted(PAD, PAD, -PAD, -PAD);
		const QIcon icon = qvariant_cast<QIcon>(index.data(Qt::DecorationRole));
		if (!icon.isNull()) {
			const QSize art = drawn(index, across_now(option) * 3 / 4 - 2 * PAD);
			const QRect over = QStyle::alignedRect(option.direction, Qt::AlignLeft | Qt::AlignTop, art, at);
			if (index.data(ROLE_PICTURE).isValid())
				p->drawPixmap(over, icon.pixmap(icon.actualSize(QSize(4096, 4096))));
			else
				icon.paint(p, over, Qt::AlignLeft | Qt::AlignTop);
			at.setTop(at.top() + art.height() + GAP);
		}
		p->setPen(colours.ink);
		{
			const QString body = index.data(ROLE_BODY).toString();
			fzn_paragraphs words;

			(void)words.lay(body, option.font, at.width(), styles_of(index, ROLE_BODY_WORDS, body));
			words.draw(p, at.topLeft(), marked ? fzn_found_in(body, looked_for, colours.ink, colours.fill)
			                                   : QVector<QTextLayout::FormatRange>());
		}
		p->setFont(small(option.font));
		p->setPen(colours.small);
		p->drawText(at, Qt::AlignRight | Qt::AlignBottom, index.data(ROLE_META).toString());
		p->restore();
		/* ITS BOX, sec 2274, in the quarter beside the bubble that is always free. */
		const QVariant ticked = index.data(Qt::CheckStateRole);
		if (ticked.isValid()) {
			QStyleOptionViewItem box = option;
			const QStyle *style = box.widget ? box.widget->style() : QApplication::style();
			const QSize is(style->pixelMetric(QStyle::PM_IndicatorWidth, nullptr, box.widget),
			               style->pixelMetric(QStyle::PM_IndicatorHeight, nullptr, box.widget));

			box.rect = QRect(QPoint(in == (option.direction == Qt::LeftToRight) ? across_now(option) - 2 * PAD - is.width()
			                                                                     : option.rect.left() + 2 * PAD,
			                        b.center().y() - is.height() / 2),
			                 is);
			box.state &= ~(QStyle::State_On | QStyle::State_Off | QStyle::State_HasFocus);
			box.state |= ticked.toInt() == Qt::Checked ? QStyle::State_On : QStyle::State_Off;
			style->drawPrimitive(QStyle::PE_IndicatorItemViewItemCheck, &box, p, box.widget);
		}
	}

	QSize sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const override
	{
		const int above = over(option, index);

		if (!narrow)
			return QStyledItemDelegate::sizeHint(option, index) + QSize(0, above + taller(option, index));
		return QSize(across_now(option), bubble(option, index).height() + GAP + above);
	}

protected:
	/* A DESKTOP'S ROW gives a picture its own room, not a sticker's. */
	void initStyleOption(QStyleOptionViewItem *option, const QModelIndex &index) const override
	{
		QStyledItemDelegate::initStyleOption(option, index);
		if (index.data(ROLE_PICTURE).isValid())
			option->decorationSize = index.data(ROLE_PICTURE).toSize();
	}

private:
	static QVector<QTextLayout::FormatRange> styles_of(const QModelIndex &index, int role, const QString &text)
	{
		const QVariant from = index.data(role);
		auto styles = from.isValid() ? fzn_line_styles(text, from.toInt()) : QVector<QTextLayout::FormatRange>();

		/* STILL TO BE HEARD, sec 2360: all of it bold, as a mail not read is. */
		if (index.data(ROLE_UNHEARD).toBool()) {
			QTextLayout::FormatRange all;

			all.start = 0;
			all.length = text.size();
			all.format.setFontWeight(QFont::Bold);
			styles.prepend(all);
		}
		return styles;
	}
	/* HOW MUCH TALLER A DESKTOP'S ROW IS for the emphasis in it, sec 2273: bold words are wider
	 * and wrap sooner than the style, which knows of none, measures. */
	int taller(const QStyleOptionViewItem &option, const QModelIndex &index) const
	{
		QString text = index.data(Qt::DisplayRole).toString();
		const auto styles = styles_of(index, ROLE_ROW_WORDS, text);

		if (styles.isEmpty())
			return 0;
		QStyleOptionViewItem opt = option;
		initStyleOption(&opt, index);
		opt.rect = QRect(0, 0, across_now(option), QWIDGETSIZE_MAX);
		const QStyle *style = opt.widget ? opt.widget->style() : QApplication::style();
		const int margin = style->pixelMetric(QStyle::PM_FocusFrameHMargin, nullptr, opt.widget) + 1;
		const int room = style->subElementRect(QStyle::SE_ItemViewItemText, &opt, opt.widget).width() - 2 * margin;
		QTextLayout words(text.replace(QLatin1Char('\n'), QChar::LineSeparator), opt.font);
		const qreal plain = fzn_lay_row(words, opt, room, {});

		return qMax(0, qCeil(fzn_lay_row(words, opt, room, styles) - plain));
	}
	/* EACH LINE'S WORDS MEASURED ONCE a width and a font, sec 2154: the list
	 * asks every row's size again whenever one is put in, and laying each
	 * out was most of what a long conversation's older page cost. */
	mutable QHash<QString, QSize> m_measured;
	mutable QFont m_measured_font;
	mutable int m_measured_width = -1;
	QSize words_size(const QFont &font, int width, const QString &body,
	                 const QVector<QTextLayout::FormatRange> &styles) const
	{
		if (width != m_measured_width || font != m_measured_font) {
			m_measured.clear();
			m_measured_font = font;
			m_measured_width = width;
		}
		const QString key = styles.isEmpty() ? body : body + QChar::Null + QString::number(styles.size());
		const auto had = m_measured.constFind(key);
		if (had != m_measured.constEnd())
			return *had;
		const QSize is = measure(font, width, body, styles);
		m_measured.insert(key, is);
		return is;
	}
	static QSize measure(const QFont &font, int width, const QString &body,
	                     const QVector<QTextLayout::FormatRange> &styles)
	{
		/* NO WORDS, A LINE'S HEIGHT, as Qt::TextWordWrap measured them: a
		 * sticker's bubble keeps its room for the time beneath. */
		if (body.isEmpty())
			return QSize(0, QFontMetrics(font).height());
		/* A WORD WIDER THAN THE BUBBLE IS BROKEN ANYWHERE (sec 2015): a pasted card or a
		 * link is one word, which ran past the bubble, and this user's, placed by its
		 * width, began off the screen. */
		fzn_paragraphs words;
		const QSizeF is = words.lay(body, font, width, styles);
		return QSize(qCeil(is.width()), qCeil(is.height()));
	}
	/* WHAT IS DRAWN OVER THE WORDS, as large as it is drawn: a picture within
	 * the bubble's width, a sticker at its own size. */
	static QSize drawn(const QModelIndex &index, int most)
	{
		const QSize is = index.data(ROLE_PICTURE).toSize();

		if (is.isEmpty())
			return QSize(STICKER_PX, STICKER_PX);
		return is.width() <= most ? is : is.scaled(QSize(most > 1 ? most : 1, is.height()), Qt::KeepAspectRatio);
	}
	static constexpr int PAD = 6, GAP = 4;
	/* EACH IN THE MIDDLE OF WHAT IS SHOWN, a rule either side: the day
	 * quiet, the unread in the highlight's colour. */
	void paint_over(QPainter *p, const QStyleOptionViewItem &option, const QModelIndex &index) const
	{
		const QFont font = small(option.font);
		const QFontMetrics fm(font);
		QRect at(option.rect.left() + PAD, option.rect.top() + GAP, across_now(option) - 2 * PAD, fm.height());

		for (const int role : { ROLE_DAY, ROLE_UNREAD }) {
			const QString said = index.data(role).toString();

			if (said.isEmpty())
				continue;
			const QColor ink = role == ROLE_DAY ? fzn_dim(option.palette)
			                                    : fzn_readable(option.palette.color(QPalette::Highlight),
			                                                   option.palette.color(QPalette::Base));
			const QString shown = fm.elidedText(said, Qt::ElideRight, at.width());
			const int w = fm.horizontalAdvance(shown), side = (at.width() - w) / 2 - 2 * PAD;

			p->save();
			p->setFont(font);
			p->setPen(ink);
			p->drawText(at, Qt::AlignCenter, shown);
			if (side > 0) {
				const int y = at.center().y();

				p->drawLine(at.left(), y, at.left() + side, y);
				p->drawLine(at.right() - side, y, at.right(), y);
			}
			p->restore();
			at.translate(0, fm.height() + GAP);
		}
	}
	/* THE LIST'S WIDTH NOW, as wide as its viewport is at this moment,
	 * else the item's own. */
	int across_now(const QStyleOptionViewItem &option) const
	{
		const auto *list = qobject_cast<const QAbstractItemView *>(parent());

		if (list && list->viewport()->width() > 0)
			return list->viewport()->width();
		return option.rect.width();
	}
	static QFont small(const QFont &f) { return fzn_bubble_small_font(f); }
};
/* The most bytes of a sticker's thumbnail read, as the picker reads. */
#define ART_MAX (256u * 1024u)

struct fzn_conversation_view::art {
	QHash<QByteArray, QIcon> drawn;
	/* EACH STICKER'S SOUND, written once into a directory the view owns and
	 * removes with it, by sticker (sec 1301). */
	QTemporaryDir sounds;
	QHash<QByteArray, QString> sound_at;
	/* A POP-UP STICKER'S POP-UP ART and its format, by sticker (sec 1302). */
	QHash<QByteArray, QByteArray> popup_art;
	QHash<QByteArray, int> popup_format;
	QByteArray popping;
	/* AN EFFECT STICKER plays behind the lines rather than over them (sec
	 * 1315): its frame painted on the viewport before the lines are. */
	bool behind = false;
	QPixmap behind_frame;
	QElapsedTimer popped_for;
	/* A LOTTIE STICKER'S ART, by the same key, kept to play it (sec 1300). */
	QHash<QByteArray, QByteArray> lottie;
	/* ITS FORMAT: a Lottie, or a raster one of more than one frame -- an
	 * APNG or animated WebP (sec 1322), played as a Lottie is. */
	QHash<QByteArray, int> moving_format;
	QElapsedTimer playing_for;
	/* EACH PACK'S STICKERS, read once a pack for their boxes (sec 1295):
	 * by the pack's word, each sticker by its id. */
	QHash<QByteArray, QHash<qulonglong, fzn_rpc_node_sticker_item_t>> boxes;
};

/* THE PICTURES OF THE LINES SHOWN, sec 1767, by their files' roots. */
struct fzn_conversation_view::pictures {
	QHash<QByteArray, QPixmap> drawn; /* a null one is no picture */
	QList<QByteArray> wanted;         /* whole files' references, read one at a time */
	QSet<QByteArray> asked;           /* fetched, and looked for until here */
	QSet<QByteArray> here;            /* voice messages whole here, asked after no more */
	fzn_picture_load reading, large;
	fzn_file_load voice;
	QImage shown;
	QString name;
	QByteArray ref; /* the one shown large */
	/* WHAT EACH CAME TO, sec 1999, said on its line: by root, empty for none. */
	QHash<QByteArray, QString> words;
	/* A MOVING ONE SHOWN LARGE, played from its bytes. */
	QByteArray moving;
	QBuffer *moving_from = nullptr;
	QMovie *movie = nullptr;
	int looks = 0;
	int fetches = -1; /* the setting, read once a conversation; -1 not yet */
	bool waits_said = false; /* that some wait for Wi-Fi, once a conversation */
};

/* A sticker line's words, the sender's: empty for any other line. */
static QString sticker_text_of(const char *text, size_t len)
{
	static fzn_sticker_ref_t ref;

	if (!fzn_sticker_ref_parse(text, len, &ref) || !ref.length || !ref.text_len)
		return QString();
	return QString::fromUtf8(ref.text, (int)ref.text_len);
}

/* A sticker line's pack and id, "PACK ID"; empty for any other line, and
 * for a fuzzypickles reference, which names no pack a node can read. */
static QByteArray sticker_of(const char *text, size_t len)
{
	static fzn_sticker_ref_t ref;
	char word[145];

	if (!fzn_sticker_ref_parse(text, len, &ref) || !ref.length)
		return QByteArray();
	fzn_rpc_sticker_pack_word(&ref, ref.length, word);
	return QByteArray(word, 144) + ' ' + QByteArray::number((qulonglong)ref.id);
}

/* The reference a line's text names, as the bytes an item keeps: root, key,
 * the size in eight bytes, then the name; empty for a line naming none. */
static QByteArray file_of(const char *text, size_t len)
{
	static fzn_attachment_t f;
	QByteArray out;

	if (!fzn_attachment_parse(text, len, &f))
		return out;
	out.append((const char *)f.root, 32);
	out.append((const char *)f.key, 32);
	for (int i = 7; i >= 0; i--)
		out.append((char)(uint8_t)(f.size >> (8 * i)));
	out.append(f.name, (int)f.name_len);
	return out;
}

static uint64_t file_size(const QByteArray &ref)
{
	uint64_t v = 0;
	for (int i = 0; i < 8; i++)
		v = (v << 8) | (uint8_t)ref.at(64 + i);
	return v;
}

/* LINES ASKED FOR, a page at a time: the newest first, older on demand. */
#define LINES_PAGE 200u
/* How many of them, at the most, for the first unread to be opened at (sec 2154). */
#define UNREAD_PAGES 5
/* How long a press is held for a line's menu: a phone's long press. */
#define FZN_HOLD_MS 600
/* How long a file asked for by opening it is waited for: a day. */
#define FZN_PENDING_SAVE_S (24 * 3600)

/* The most lines shown: the newest, as many as a conversation's screen
 * holds and a few pages more. */
#define LINES_MAX 200u

/* WHERE THIS USER'S OWN LINE HAS GOT TO, said after it (sec 1128); nothing
 * for a line that came in. ONE NOTHING IS KNOWN OF YET IS SENDING, sec 1241:
 * said as nothing, a line on its way could not be told from one stuck
 * (fuzzypickles' 1700Z item 1). */
static QString state_words(const fzn_rpc_inbox_entry_t *l, unsigned read_by = 0)
{
	return fzn_conversation_view::state_said(l->outgoing != 0, l->state, read_by);
}

QString fzn_conversation_view::state_said(bool outgoing, unsigned state, unsigned read_by)
{
	/* A LINE THAT CAME IN, ITS WRITER'S PERSON SAYING IT WAS NOT THEIRS, sec 2062: kept, and said
	 * so after it, every time. */
	if (!outgoing && state == FZN_RPC_LINE_DISOWNED)
		return QObject::tr(" (they say a device they took out sent this, not they)");
	if (!outgoing || state == FZN_RPC_LINE_UNSENT)
		return QString();
	/* A GROUP'S LINE, HOW MANY READ IT, sec 1273, as LINE's "Read 3". */
	if (read_by)
		return QObject::tr(" (read by %n)", nullptr, (int)read_by);
	switch ((fzn_rpc_line_state_t)state) {
	case FZN_RPC_LINE_DELIVERED:
	case FZN_RPC_LINE_SETTLED:
		return QObject::tr(" (delivered)");
	case FZN_RPC_LINE_HANDED_OVER:
		return QObject::tr(" (with a relay)");
	case FZN_RPC_LINE_NOT_DELIVERED:
		return QObject::tr(" (not delivered)");
	case FZN_RPC_LINE_READ:
		return QObject::tr(" (read)");
	case FZN_RPC_LINE_NONE:
		return QObject::tr(" (sending)");
	case FZN_RPC_LINE_UNSENT:
		break;
	case FZN_RPC_LINE_TAKEN_OUT:
		return QObject::tr(" (sent from a device you took out, not by you)");
	case FZN_RPC_LINE_DISOWNED:
		break;
	}
	return QString();
}

/* LINES ABOUT OTHER LINES, sec 1282: each line's words by its id, for a
 * reply to quote, and each reaction folded under the line it names, each
 * sender's newest standing and none taking theirs back. Gathered over the
 * lines shown, oldest first: a reply to a line older than the page says
 * so rather than quoting it. */
/* WHAT WAITS TO BE SENT LOOKED AT AGAIN, in looks of the watch: some 10 s (sec 2186). */
#define LATER_LOOK_EVERY 5
/* WHAT COUNTS AS HEARD, sec 2360: so much of a voice message, or all of one that is shorter. One
 * begun by a slip and stopped is still to be heard. */
#define HEARD_MS 3000
/* HOW LONG A LOOK at the files waited for may hold the window, past the one it is at. */
#define LAND_MS 50

struct about_lines {
	QHash<QByteArray, QString> words;
	QHash<QByteArray, QHash<QByteArray, QByteArray>> reactions;
	/* EDITS, sec 1783: each writer's newest of each line, by the line's id
	 * and the writer, with when it was sent -- an edit counts only from its
	 * line's own writer, within FZN_MESSAGE_EDIT_WINDOW_MS, so one from
	 * anybody else stands beside it and is never read. A group's lines name
	 * their writer by key and name; a contact's are all the contact's. */
	struct edit {
		QByteArray words;
		uint64_t at = 0;
	};
	QHash<QByteArray, edit> edits;
	/* WHAT IS SAID OF EACH POLL, sec 2272, by the poll's id and in the lines' own order:
	 * votes, and ends. */
	struct poll_word {
		QByteArray writer;
		QString name;
		uint32_t choices = 0;
		bool end = false;
	};
	QHash<QByteArray, QVector<poll_word>> polls;
	bool group = false;
	/* WHO ARE CALLED EACH NAME here, by their keys, sec 2411: two contacts may share one (sec 893). */
	QHash<QByteArray, QSet<QByteArray>> called;
	/* THE LINES THIS USER KEEPS, sec 2185, by their ids. */
	QSet<QByteArray> kept;
	/* AND THE VOICE MESSAGES HEARD, sec 2360, where the node keeps which were. */
	QSet<QByteArray> heard;
	bool says_heard = false;
	/* THOSE THAT WENT AFTER THE TIME CHOSEN, sec 2186, by their ids: when they were to go. */
	QHash<QByteArray, qint64> late;
	qint64 now_ms = 0;
	/* A FILE NOT TO BE HAD, in the host's words where it gave any (sec 2089). */
	fzn_hidden_file_words_t hidden;
};

/* THE LINES HELD, sec 2006: the node's rows of every page shown, newest
 * first -- a contact's as a group's, with no readers -- whose they are, and
 * where the oldest page ended, for the next. */
struct fzn_conversation_view::held {
	QString of;
	QVector<fzn_rpc_group_line_t> lines;
	fzn_rpc_lines_place_t place;
	bool more = false;
	/* THE UNREAD, sec 2154: the first of them and how many. As one is opened
	 * there is only a count, `counted`, up from the line `top`, the newest
	 * then; `go` where the reader is to be put there. `seen` once they have
	 * been marked read, and `read_to` the line they were read to, so that
	 * what comes unseen after it is where the unread begin next. */
	QByteArray unread, top, read_to;
	int unread_n = 0, counted = 0;
	bool go = false, seen = false;
	/* THE OLDER PAGES ASKED AGAIN, sec 2158, a page a turn of the event loop,
	 * and what was held as the last of them came; `let_go` the lines this view
	 * itself let go. */
	QVector<fzn_rpc_group_line_t> again, was;
	fzn_rpc_lines_place_t again_place;
	QSet<QByteArray> let_go;
	QSet<QByteArray> unhidden; /* of somebody blocked, shown though (sec 2293) */
	held()
	{
		memset(&place, 0, sizeof place);
		memset(&again_place, 0, sizeof again_place);
	}
};

static QByteArray id_of(const fzn_rpc_inbox_entry_t *l)
{
	return QByteArray((const char *)l->commitment, (int)sizeof l->commitment);
}

/* WHOSE KEY WROTE A GROUP'S LINE, sec 2411: empty for any other, and from a node of before. */
static QByteArray key_of(const fzn_rpc_inbox_entry_t *l)
{
	const QByteArray key((const char *)l->writer, (int)sizeof l->writer);

	return l->outgoing || key.count('\0') == key.size() ? QByteArray() : key;
}

/* `name` AS THE WRITER OF `l` IS SHOWN: with the first digits of their key where another here has
 * the name too. */
static QString told_apart(const fzn_rpc_inbox_entry_t *l, const QString &name, const about_lines &a)
{
	const QByteArray key = key_of(l);
	const auto called = a.called.value(QByteArray(l->sender_name, (int)l->sender_name_len));
	int digits = 4;

	if (key.isEmpty() || called.size() < 2)
		return name;
	/* AS MANY AS TELL THEM APART: a key whose first four are somebody's is made in an instant. */
	for (const QByteArray &other : called)
		while (other != key && digits < 2 * key.size() && other.toHex().startsWith(key.toHex().left(digits)))
			digits += 2;
	return QStringLiteral("%1 (%2)").arg(name, QString::fromLatin1(key.toHex().left(digits)));
}

/* WHO WROTE A LINE, as an edit is checked against it: this user; a group's
 * member by their key (sec 2411), or from a node that does not say it by the
 * group's host key and the member's name, which two may share; a contact. */
static QByteArray writer_of(const fzn_rpc_inbox_entry_t *l, bool group)
{
	if (l->outgoing)
		return QByteArray("\001");
	if (!group)
		return QByteArray("\002");
	const QByteArray key = key_of(l);
	if (!key.isEmpty())
		return QByteArray("\003") + key;
	return QByteArray((const char *)l->sender_host_pubkey, 32) + QByteArray(l->sender_name, (int)l->sender_name_len);
}

/* THE NEWEST EDIT OF `l` BY ITS WRITER, made in time, or NULL. */
static const about_lines::edit *edit_for(const fzn_rpc_inbox_entry_t *l, const about_lines &a)
{
	const auto e = a.edits.find(id_of(l) + writer_of(l, a.group));

	/* A POLL STANDS AS IT WAS ASKED: other words under the votes given would say of people
	 * what they never answered (sec 2272). So does who was introduced. */
	if (e == a.edits.end() || fzn_message_stands(l->text, l->text_len) || l->state == FZN_RPC_LINE_UNSENT || e->at < l->stime
	    || e->at - l->stime > FZN_MESSAGE_EDIT_WINDOW_MS / 1000u)
		return nullptr;
	return &*e;
}

static QByteArray raw_of(const fzn_rpc_inbox_entry_t *l, const about_lines &a)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t at = 0;

	if (l->state == FZN_RPC_LINE_UNSENT)
		return QByteArray();
	if (!fzn_message_reply_parse(l->text, l->text_len, id, &at))
		at = 0;
	if (const about_lines::edit *e = edit_for(l, a)) {
		/* A FILE SENT STAYS, sec 2290, with the words its edit gives it. */
		char now[2u * FZN_RPC_PEER_TEXT_MAX + 2u];
		const size_t n = fzn_message_edited(l->text + at, l->text_len - at, e->words.constData(), (size_t)e->words.size(),
		                                    now, sizeof now);

		return QByteArray(now, (int)n);
	}
	return QByteArray(l->text + at, (int)(l->text_len - at));
}

static bool edit_of(const fzn_rpc_inbox_entry_t *l, QByteArray *to, QByteArray *words)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t at = 0;

	if (!fzn_message_edit_parse(l->text, l->text_len, id, &at))
		return false;
	*to = QByteArray((const char *)id, (int)sizeof id);
	*words = QByteArray(l->text + at, (int)(l->text_len - at));
	return true;
}

static bool reaction_of(const fzn_rpc_inbox_entry_t *l, QByteArray *to, QByteArray *reaction)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t at = 0, n = 0;

	if (!fzn_message_reaction_parse(l->text, l->text_len, id, &at, &n))
		return false;
	*to = QByteArray((const char *)id, (int)sizeof id);
	*reaction = QByteArray(l->text + at, (int)n);
	return true;
}

/* A VOTE OR A POLL'S END, kept under its poll: false for any other line. */
static bool poll_word_of(const fzn_rpc_inbox_entry_t *l, about_lines *a)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	about_lines::poll_word w;

	w.end = fzn_message_poll_end_parse(l->text, l->text_len, id);
	if (!w.end && !fzn_message_vote_parse(l->text, l->text_len, id, &w.choices))
		return false;
	w.writer = writer_of(l, a->group);
	w.name = l->outgoing ? QString() : told_apart(l, fzn_poll_words(l->sender_name, l->sender_name_len), *a);
	a->polls[QByteArray((const char *)id, (int)sizeof id)] << w;
	return true;
}

/* THE POLL `l` AS IT STANDS, by the one count every client makes: false for any other line. */
static bool poll_as_it_stands(const fzn_rpc_inbox_entry_t *l, const about_lines &a, fzn_poll_shown *out)
{
	const QVector<about_lines::poll_word> said = a.polls.value(id_of(l));
	QVector<fzn_message_poll_said_t> counted(said.size());
	QHash<QByteArray, int> met;
	fzn_message_poll_count_t count;
	fzn_message_poll_t p;

	if (l->state == FZN_RPC_LINE_UNSENT || !fzn_message_poll_parse(l->text, l->text_len, &p))
		return false;
	for (int i = 0; i < said.size(); i++) {
		fzn_message_poll_said_t s;

		memset(&s, 0, sizeof s);
		if (!met.contains(said[i].writer))
			met.insert(said[i].writer, met.size());
		s.who = (size_t)met.value(said[i].writer);
		s.choices = said[i].choices;
		s.end = said[i].end;
		s.asker = said[i].writer == writer_of(l, a.group);
		counted[i] = s;
	}
	fzn_message_poll_tally(&p, counted.data(), (size_t)counted.size(), &count);
	*out = fzn_poll_shown();
	out->question = fzn_poll_words(p.question, p.question_len);
	out->any = p.any != 0;
	out->ended = count.ended != 0;
	out->mine = l->outgoing && l->state != FZN_RPC_LINE_TAKEN_OUT;
	out->people = (int)count.people;
	for (size_t o = 0; o < p.options; o++) {
		QStringList who;

		for (int i = 0; i < said.size(); i++) {
			if (!counted[i].stands || !(counted[i].choices >> o & 1u))
				continue;
			if (!said[i].name.isEmpty())
				who << said[i].name;
			else
				who.prepend(QObject::tr("you"));
		}
		out->options << fzn_poll_words(p.option[o], p.option_len[o]);
		out->who << who;
	}
	for (int i = 0; i < said.size(); i++)
		if (counted[i].stands && said[i].writer == QByteArray("\001"))
			out->chosen = counted[i].choices;
	return true;
}

static void gather(const QVector<const fzn_rpc_inbox_entry_t *> &oldest_first, about_lines *a)
{
	for (const fzn_rpc_inbox_entry_t *l : oldest_first) {
		QByteArray to, reaction;

		/* WHAT A DEVICE TAKEN OUT SAID OF OTHER LINES is not its person's word, sec 2295. */
		if (FZN_RPC_LINE_NOT_THEIRS(l->state) && fzn_message_folded(l->text, l->text_len))
			continue;
		/* AN EDIT, sec 1783: the newest standing; its line is told after. */
		if (edit_of(l, &to, &reaction)) {
			a->edits[to + writer_of(l, a->group)] = { reaction, l->stime };
			continue;
		}
		if (reaction_of(l, &to, &reaction)) {
			const QByteArray who = writer_of(l, a->group);

			if (reaction.isEmpty())
				a->reactions[to].remove(who);
			else
				a->reactions[to][who] = reaction;
			continue;
		}
		if (poll_word_of(l, a))
			continue;
		a->words.insert(id_of(l), l->state == FZN_RPC_LINE_UNSENT ? QObject::tr("This line was taken back.")
		                                                          : fzn_line_brief(l->text, l->text_len, a->hidden));
	}
	/* A LINE QUOTED BY A REPLY IS QUOTED AS IT NOW READS. */
	for (const fzn_rpc_inbox_entry_t *l : oldest_first)
		if (edit_for(l, *a)) {
			const QByteArray now = raw_of(l, *a);

			a->words.insert(id_of(l), fzn_line_brief(now.constData(), (size_t)now.size(), a->hidden));
		}
}

/* WHAT A PERSON WROTE OF `raw`: with a file, the words it went with, and else all of it. */
static QString said_with(const QByteArray &raw)
{
	return QString::fromUtf8(fzn_message_caption_at(raw.constData(), (size_t)raw.size()) ? fzn_file_words(raw) : raw);
}

/* A LINE'S WORDS, a reply's with the start of the line it answers, and the
 * reactions to it after, each with how many gave it. `*words_at` is where the
 * words a file came with begin in them (sec 2290), else left as it is. */
static QString shown_words(const fzn_rpc_inbox_entry_t *l, const about_lines &a, int *words_at)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t at = 0;
	QString said;

	const about_lines::edit *edited = edit_for(l, a);
	fzn_poll_shown poll;

	/* TAKEN BACK BY ITS SENDER, sec 1284: its text gone, said so. */
	if (l->state == FZN_RPC_LINE_UNSENT)
		said = QObject::tr("This line was taken back.");
	else if (poll_as_it_stands(l, a, &poll))
		said = poll.words();
	else if (fzn_message_reply_parse(l->text, l->text_len, id, &at)) {
		const QString to = a.words.value(QByteArray((const char *)id, (int)sizeof id)).simplified();
		const QByteArray own = raw_of(l, a);
		const QString body = fzn_line_words(own.constData(), (size_t)own.size(), a.hidden);
		said = to.isEmpty() ? QObject::tr("(in reply to a line not shown) %1").arg(fzn_own_way_begun(body))
		                    : QObject::tr("(in reply to \"%1\") %2")
		                              .arg(fzn_own_way(to.size() > 40 ? to.left(39) + QChar(0x2026) : to), fzn_own_way_begun(body));
	} else if (edited) {
		const QByteArray own = raw_of(l, a);

		said = fzn_line_words(own.constData(), (size_t)own.size(), a.hidden);
	} else if (fzn_fade_said(l->text, l->text_len, l->outgoing, &said)) {
		/* HOW LONG LINES STAY, sec 2160. */
	} else if (fzn_person_said(l->text, l->text_len, l->outgoing, &said)) {
		/* SOMEBODY INTRODUCED, sec 2284. */
	} else if (fzn_pin_said(l->text, l->text_len, l->outgoing, &said)) {
		/* A LINE PINNED for everybody, or none any more, sec 2277. */
	} else {
		said = fzn_line_words(l->text, l->text_len, a.hidden);
	}
	/* COUNTED FROM THE END, where they stand whatever is said before them. */
	if (l->state != FZN_RPC_LINE_UNSENT) {
		const QByteArray under = fzn_file_words(raw_of(l, a));

		if (!under.isEmpty())
			*words_at = (int)(said.size() - fzn_said_lines(under.constData(), (size_t)under.size()).size());
	}
	/* CHANGED BY ITS WRITER, sec 1783, and said so. */
	if (edited)
		said += QObject::tr(" (edited)");
	const auto r = a.reactions.find(id_of(l));
	if (r != a.reactions.end() && !r->isEmpty()) {
		QMap<QByteArray, int> counts;
		QStringList parts;
		char shown[4u * FZN_MESSAGE_REACTION_MAX + 1u];

		for (const QByteArray &one : *r)
			counts[one]++;
		for (auto c = counts.constBegin(); c != counts.constEnd(); ++c) {
			fzn_rpc_tty_escape(c.key().constData(), (size_t)c.key().size(), shown, sizeof shown);
			parts << QStringLiteral("%1 %2").arg(QString::fromUtf8(shown)).arg(c.value());
		}
		said += QStringLiteral(" [%1]").arg(parts.join(QStringLiteral(", ")));
	}
	return said;
}

static QString failed_words(const fzn_gui_rpc *r)
{
	return QString::fromUtf8(fzn_gui_rpc_silent(r));
}

struct fzn_conversation_view::saving {
	struct one {
		QByteArray ref;
		QString where;
		int how; /* 0 a save; FZN_OPEN_* a copy handed on once written (sec 1991) */
	};
	QVector<one> queue;
	QTemporaryFile *staged = nullptr;
	QByteArray at;
	uint64_t from = 0;
	bool begun = false;

	void let_go()
	{
		delete staged;
		staged = nullptr;
		at.clear();
		from = 0;
		begun = false;
	}
	~saving() { let_go(); }
};

/* TWO THINGS A PERSON WROTE, neither lost, in one box. */
static QString both_drafts(const QString &first, const QString &second)
{
	return first.trimmed().isEmpty() ? second : second.trimmed().isEmpty() ? first : first + QLatin1Char('\n') + second;
}

static QString choice_key(const QListWidgetItem *item);

fzn_conversation_view::fzn_conversation_view(fzn_notebook_view_ask_t ask, void *ask_ctx,
                                             QWidget *parent)
    : QWidget(parent), m_rpc(new fzn_gui_rpc), m_blocked(new fzn_blocked_people), m_art(new art), m_now(0),
      m_faces(new fzn_faces(this, ask, ask_ctx, [this]() {
	      draw_face();
	      draw_names();
	      if (m_face_changed)
		      m_face_changed();
      })), m_held(new held)
{
	/* TOLD WHEN A HOST PINS THE LAYOUT, sec 1580. */
	fzn_phone_layout_watch(this);
	fzn_gui_rpc_init(m_rpc, ask, ask_ctx);
	m_work = new fzn_long_work(this);
	m_sending = new fzn_long_work(this);
	m_sending_on = new fzn_long_work(this);

	m_title = fzn_plain_label(this);
	m_title->setWordWrap(true);
	m_lines = new QListWidget(this);
	{
		QScrollBar *bar = m_lines->verticalScrollBar();
		connect(bar, &QScrollBar::valueChanged, [this, bar](int v) {
			if (m_filling)
				return;
			const bool was = m_follow;
			m_follow = v >= bar->maximum();
			if (m_follow && !was)
				back_at_end();
			naming_seen();
		});
		/* A WINDOW GROWN, or lines laid out late, keeps a reader at the end
		 * there. */
		connect(bar, &QScrollBar::rangeChanged, [this, bar](int, int max) {
			if (m_follow && !m_filling)
				bar->setValue(max);
			/* OPENED AT THE UNREAD BEFORE THERE WAS THE ROOM TO KNOW, sec
			 * 2154: all of it shows now, so the reader is at the end. */
			else if (!m_filling && max == 0 && isVisible() && m_lines->count()) {
				m_follow = true;
				back_at_end();
			}
		});
	}
	m_lines->setWordWrap(true);
	m_lines->setIconSize(QSize(STICKER_PX, STICKER_PX));
	m_play = new QTimer(this);
	m_play->setInterval(PLAY_FRAME_MS);
	connect(m_play, &QTimer::timeout, [this]() { play_frame(); });
	/* A POP-UP STICKER, over the log and not in it (sec 1302): clicks go
	 * through to the lines beneath. */
	m_popup = fzn_plain_label(m_lines->viewport());
	m_popup->setAlignment(Qt::AlignCenter);
	m_popup->setAttribute(Qt::WA_TransparentForMouseEvents);
	m_popup->hide();
	m_lines->viewport()->installEventFilter(this);
	/* ROOM FOR TWO LINES AT LEAST, sec 1541, not a list's own 70 px: a
	 * phone window with its insets spent has little to spare. */
	m_lines->setMinimumHeight(2 * m_lines->fontMetrics().height() + 2 * m_lines->frameWidth());
	m_pop = new QTimer(this);
	m_pop->setInterval(PLAY_FRAME_MS);
	connect(m_pop, &QTimer::timeout, [this]() { pop_frame(); });
	m_lines->setAccessibleName(tr("The conversation's lines"));
	m_bubbles = new bubble_delegate(m_lines);
	m_lines->setItemDelegate(m_bubbles);
	/* EACH ROW ITS OWN HEIGHT, a bubble's being its text's. */
	m_lines->setUniformItemSizes(false);
	/* LAID OUT AGAIN AS ITS WIDTH CHANGES, a scrollbar coming or going
	 * included: bubbles measured once ran under the scrollbar that their
	 * own height then brought, and the list scrolled sideways on a phone
	 * (sec 1705's pass at 320 px). */
	m_lines->setResizeMode(QListView::Adjust);
	m_text = new qtkit_line_box(this);
	m_text->setPlaceholderText(tr("Write a line"));
	m_text->setAccessibleName(tr("A line to send"));
	m_send = new QPushButton(tr("Send"), this);
	m_older_again = new QTimer(this);
	m_older_again->setSingleShot(true);
	connect(m_older_again, &QTimer::timeout, [this]() { older_again(); });
	m_older = new QPushButton(tr("Older lines"), this);
	m_send_file = new QPushButton(tr("Attach"), this);
	m_send_file->setAccessibleName(tr("Send a file or a poll"));
	/* A REACTION TO THE CHOSEN LINE, sec 1282: a few, as LINE and Signal
	 * offer, from a menu -- the notice holds one action, a reply. */
	m_react = new QPushButton(tr("React"), this);
	m_react->setAccessibleName(tr("React to the chosen line"));
	/* LINES THAT CAME BELOW, sec 1518: a reader scrolled up is kept where
	 * they are, and told that more came, with the way down to them. */
	m_below = new QPushButton(this);
	m_below->setAccessibleName(tr("Go to the newest lines"));
	m_below->hide();
	/* WHERE THIS USER IS NAMED, sec 2156: a group's lines not yet read may be
	 * hundreds, and the one that asks for them is somewhere among them. */
	m_named = new fzn_words_button(QString(), this);
	m_named->setAccessibleName(tr("Go to where you were named"));
	m_named->hide();
	connect(m_named, &QPushButton::clicked, [this]() { (void)show_named(); });
	/* OPENED THROUGH THE HOST'S HOOK (sec 1515): a button's own menu pops
	 * itself, past fzn_menu_exec, the abort under TalkBack that
	 * menu_exec.h exists for (fuzzypickles, inbox 20261127T0950Z). */
	connect(m_react, &QPushButton::clicked, [this]() {
		QMenu menu;
		for (const QString &r : reactions())
			menu.addAction(r)->setData(r);
		/* THE LINE CHOSEN AS IT WAS PRESSED, and its conversation still. */
		const QListWidgetItem *item = m_lines->currentItem();
		const QByteArray id = item ? item->data(ROLE_ID).toByteArray() : QByteArray();
		const QByteArray in = open_who();
		QAction *chosen = fzn_menu_exec(&menu, m_react, m_react->mapToGlobal(QPoint(0, m_react->height())));
		if (chosen && in == open_who())
			(void)react(id, chosen->data().toString());
	});
	m_react->setEnabled(false);
	/* ONE NOTICE, ITS ONE ACTION (sec 1253): what an act came to, or the
	 * one thing the chosen line offers -- where three buttons stood, most
	 * of them disabled, beside a status line. */
	m_notice = new fzn_notice_line(this);

	/* THE LINE BEING WRITTEN, beside its buttons on a wide screen and on a
	 * row of its own above them on a phone's, where beside three buttons
	 * it was squeezed to "Writ..." (sec 1705's pass at 320 px). */
	m_write = new QGridLayout;
	auto *write = m_write;
	/* A STICKER BY SEND, not a page of its own (fuzzypickles' 1700Z item 3,
	 * sec 1243): the picker opens below the line being written. */
	m_stickers = new QPushButton(tr("Sticker"), this);
	m_stickers->setCheckable(true);
	m_stickers->setAccessibleName(tr("Choose a sticker to send"));
	m_picker = new fzn_sticker_picker_view(ask, ask_ctx, this);
	m_picker->hide();
	/* ESCAPE CLOSES IT, as it closes a menu; its button alone did. */
	m_picker->installEventFilter(this);
	m_picker->on_pick([this](const QString &ref) { (void)send_sticker(ref); });
	m_picker->on_pick_words([this](const QByteArray &pack, quint64 id, int limit, const QString &what) {
		ask_sticker_words(pack, id, limit, what);
	});
	/* STICKERS FOR WHAT IS TYPED, sec 1272: one row, above the line. */
	m_suggest = new QListWidget(this);
	m_suggest->setViewMode(QListView::IconMode);
	m_suggest->setFlow(QListView::LeftToRight);
	m_suggest->setWrapping(false);
	m_suggest->setIconSize(QSize(56, 56));
	/* ONE ROW TALL: the icon and a line of words, from the font, so a
	 * character cell sizes it as well as a screen does (qtty sec 7). */
	m_suggest->setMaximumHeight(56 + 2 * m_suggest->fontMetrics().height());
	m_suggest->setAccessibleName(tr("Stickers for what you are writing"));
	m_suggest->hide();
	/* THE WATCH, sec 1522: asks only while the view is shown. */
	m_watch = new QTimer(this);
	m_watch->setInterval(2000);
	connect(m_watch, &QTimer::timeout, [this]() {
		(void)land_pending(LAND_MS);
		(void)follow_arriving();
		if (isVisible() && !watch_now())
			(void)redraw_waiting();
		if (isVisible()) {
			(void)look_typing();
			look_going();
		}
	});
	m_watch->start();
	m_suggest_soon = new QTimer(this);
	m_suggest_soon->setSingleShot(true);
	m_suggest_soon->setInterval(250);
	connect(m_suggest_soon, &QTimer::timeout, [this]() { suggest_now(); });
	connect(m_text, &qtkit_line_box::edited, this, [this]() {
		m_suggest_soon->start();
		m_drafts->edited();
		typing_edited();
		m_names->look();
	});
	/* EMPHASIS BY THE KEYS other programs have for it, sec 2273: its marks put round what is
	 * chosen, or taken away again. */
	const struct {
		const char *keys;
		char mark;
	} marks[] = { { "Ctrl+B", '*' }, { "Ctrl+I", '_' }, { "Ctrl+Shift+X", '~' }, { "Ctrl+E", '`' } };
	for (const auto &m : marks) {
		auto *key = new QShortcut(QKeySequence(QLatin1String(m.keys)), m_text, nullptr, nullptr, Qt::WidgetShortcut);
		const QChar mark = QLatin1Char(m.mark);

		connect(key, &QShortcut::activated, this, [this, mark]() {
			fzn_style_put(m_text->textCursor(), mark, [this](const QTextCursor &at) { m_text->setTextCursor(at); });
		});
	}
	m_text->setToolTip(tr("*bold* (Ctrl+B), _italic_ (Ctrl+I), ~struck out~ (Ctrl+Shift+X), `as typed` (Ctrl+E)"));
	m_names = new fzn_name_list(this, m_text);
	m_names->on_people([this]() -> const QVector<fzn_rpc_person_t> & { return people(m_names->isHidden()); });
	qtkit_choose_by_screen_reader(m_names, [this](const QModelIndex &at) { (void)m_names->take(at.row()); });
	m_drafts = new fzn_draft_keeper(
	        &m_rpc->c, [this]() { return m_text->text(); }, this, [this](const QString &both) { m_text->setText(both); });
	m_drafts->set_written_elsewhere(true);
	m_drafts->on_resolve([this](const QString &place, QString *before) {
		const QString who = place.mid(1);
		QByteArray key;

		if (who == m_contact) {
			/* ASKED AGAIN where the node did not say when it was opened. */
			if (m_typing_key.size() != 32)
				m_typing_for.clear();
			key = typing_key();
		} else {
			key = key_named(who);
		}
		if (key.size() != 32)
			return QString();
		*before = QStringLiteral("chat/") + who;
		return QStringLiteral("chat/") + QString::fromLatin1(key.toHex());
	});
	connect(m_suggest, &QListWidget::itemActivated,
	        [this](QListWidgetItem *item) { (void)send_suggested(m_suggest->row(item)); });
	/* A SCREEN READER CHOOSES TOO, sec 1423: its double tap only selects. */
	qtkit_choose_by_screen_reader(m_suggest, [this](const QModelIndex &at) { (void)send_suggested(at.row()); });
	auto *col = new QVBoxLayout(this);
	/* THEIR PICTURE beside their name, sec 2225. */
	m_face = fzn_plain_label(this);
	m_face->setObjectName(QStringLiteral("conversation_face"));
	m_face->hide();
	{
		auto *head = new QHBoxLayout;

		head->addWidget(m_face);
		head->addWidget(m_title, 1);
		col->addLayout(head);
	}
	col->addWidget(m_lines, 1);
	auto *older = new QHBoxLayout;
	older->addWidget(m_older);
	older->addStretch(1);
	/* A WORD FOUND IN WHAT IS OPEN, sec 2143, beside the way to older lines:
	 * the search page finds in everything, and leaves the conversation. */
	m_find_open = new QPushButton(tr("Find"), this);
	m_find_open->setAccessibleName(tr("Find in this conversation"));
	/* THE TWO UNDER EACH OTHER where all three are wider than the screen, with large letters. */
	auto *beside = new qtkit_flow_layout(nullptr, 0, -1, -1);
	older->addLayout(beside);
	beside->addWidget(m_find_open);
	m_find = new fzn_find_lines(m_rpc, this);
	m_find->on_show([this](const QByteArray &id, const QString &looked_for) { return show_line(id, looked_for); });
	m_find->on_listing([this](bool on) { m_lines->setVisible(!on); });
	/* THE BUTTON THAT OPENED IT, away while it is open: two were called Find. */
	m_find->on_close([this]() {
		m_find_open->show();
		m_bubbles->looked_for.clear();
		m_lines->viewport()->update();
	});
	connect(m_find_open, &QPushButton::clicked, [this]() { find_open(); });
	{
		auto *key = new QShortcut(QKeySequence(QKeySequence::Find), this);
		key->setContext(Qt::WidgetWithChildrenShortcut);
		connect(key, &QShortcut::activated, [this]() { find_open(); });
	}
	/* REACT BESIDE THE LINES, not the line being written: it acts on the
	 * chosen line, and the row it would join holds a phone's 320 px only
	 * as it is (qtty_render_test). */
	beside->addWidget(m_react);
	/* ABOVE THE LINES, where the older ones go. */
	col->insertLayout(1, older);
	col->insertWidget(2, m_find);
	/* THE LINE PINNED for everybody, sec 2277, over them all. */
	m_pin = new fzn_pin_bar(this);
	m_pin->go = [this] { (void)show_line(m_pin->id()); };
	m_pin->off = [this] { ask_unpin(); };
	col->insertWidget(1, m_pin);
	m_going = new fzn_call_going(ask, ask_ctx, this);
	col->insertWidget(1, m_going);
	/* WHO HAS READ A LINE, sec 2157, in the lines' place while it is open. */
	m_line_people = new fzn_line_people(this);
	m_line_people->on_open([this](bool on) {
		m_lines->setVisible(!on);
		if (!on)
			m_lines->setFocus();
	});
	col->insertWidget(4, m_line_people, 1);
	/* WHAT WAITS FOR ITS TIME, sec 2186, where the lines end and it will stand. */
	/* A POLL ANSWERED, AND ONE ASKED, sec 2272, in the lines' place as well. */
	m_poll = new fzn_poll_votes(this);
	m_poll_ask = new fzn_poll_ask(this);
	m_poll->on_open([this](bool on) {
		m_lines->setVisible(!on);
		if (!on)
			m_lines->setFocus();
	});
	m_poll_ask->on_open([this](bool on) {
		m_lines->setVisible(!on);
		if (!on)
			m_lines->setFocus();
	});
	/* SOMEBODY INTRODUCED, AND ASKED, sec 2284, there too. */
	m_meet_pick = new fzn_meet_pick(this);
	m_meet_ask = new fzn_meet_ask(this);
	m_meet_pick->on_open([this](bool on) {
		m_lines->setVisible(!on);
		if (!on)
			m_lines->setFocus();
	});
	m_meet_ask->on_open([this](bool on) {
		m_lines->setVisible(!on);
		if (!on)
			m_lines->setFocus();
	});
	/* LINES SENT ON, sec 2291, there as well; the bar of several chosen is not for it. */
	m_send_on = new fzn_send_on(this);
	m_send_on->on_open([this](bool on) {
		/* CLOSED, WHAT HAS NOT GONE YET does not go. With all of it gone there is nothing to
		 * stop, and the page is closed from the job's own last step, which a stop would take
		 * from under itself. */
		if (!on && !m_on_lines.isEmpty())
			m_sending_on->cancel();
		m_several->setEnabled(!on);
		m_lines->setVisible(!on);
		if (!on)
			m_lines->setFocus();
	});
	m_send_on->on_send([this](const QVector<fzn_send_place> &to) { send_on(to); });
	/* A PICTURE CHANGED BEFORE IT IS SENT, sec 2302, there as well. What is said of the files
	 * staged gives its room to it. */
	m_picture_edit = new fzn_picture_edit(this);
	m_picture_edit->on_open([this](bool on) {
		m_several->setEnabled(!on);
		m_lines->setVisible(!on);
		show_staged();
		if (!on && !m_edit_first.isEmpty() && m_notice->text() == m_edit_first)
			m_notice->clear();
		m_edit_first.clear();
		if (!on)
			m_text->setFocus(Qt::OtherFocusReason); /* keyboard-not: the page closed, not to type */
	});
	m_picture_edit->on_done([this](const QVector<fzn_picture_steps> &steps, fzn_picture_made *made) { picture_changed(steps, made); });
	m_picture_edit->on_failed([this](const QString &why) { m_notice->say(why); });
	/* ITS FILES HERE, sec 2301, there as well. */
	m_space = new fzn_space_view(m_rpc, this);
	m_space->hide();
	m_space->on_close([this]() { close_space(); });
	m_meet_pick->on_introduce([this](const QByteArray &text) { return ask_poll(text); });
	m_meet_ask->on_ask([this](const QByteArray &line, const QByteArray &who, const QString &name, const QString &self) {
		return meet(line, who, name, self);
	});
	m_poll->on_vote([this](const QByteArray &id, uint32_t choices) { return vote(id, choices); });
	m_poll->on_end([this](const QByteArray &id) { return end_poll(id); });
	m_poll_ask->on_ask([this](const QByteArray &text) { return ask_poll(text); });
	m_later = new fzn_later_lines(m_rpc, this, this);
	m_later->on_open([this](bool on) {
		m_lines->setVisible(!on);
		if (!on)
			m_lines->setFocus();
	});
	m_later->on_changed([this]() { (void)refresh(); });
	m_later->on_words([this](const fzn_later_row &row) { change_later(row); });
	col->insertWidget(4, m_later, 1);
	col->insertWidget(5, m_poll, 1);
	col->insertWidget(6, m_poll_ask, 1);
	col->insertWidget(7, m_meet_pick, 1);
	col->insertWidget(8, m_meet_ask, 1);
	col->insertWidget(9, m_send_on, 1);
	col->insertWidget(10, m_picture_edit, 1);
	col->insertWidget(11, m_space, 1);
	col->addWidget(m_later->strip());
	/* THE LINE BEING WRITTEN LAST, sec 1253: on a phone the window ends at
	 * the keyboard, so what is last sits right above it -- the notice and
	 * the picker above the line, never under it. */
	/* WHO IS TYPING, under the lines they will come after (sec 1785). */
	m_typing = fzn_plain_label(this);
	m_typing->hide();
	col->addWidget(m_typing);
	col->addWidget(m_named, 0, Qt::AlignHCenter);
	col->addWidget(m_below, 0, Qt::AlignRight);
	/* A VOICE MESSAGE THAT PLAYS, sec 2321, and not on the notice: what a file sent meanwhile
	 * came to was written over by the next second. */
	m_voice = new fzn_voice_message;
	m_strip = new fzn_voice_strip(m_voice, this);
	m_strip->left = [this]() { m_lines->setFocus(Qt::OtherFocusReason); };
	m_strip->failed = [this]() { say_voice_trouble(); };
	m_voice->on_change([this]() { voice_changed(); });
	m_voice->on_moved([this]() {
		m_strip->show_place();
		heard_so_far();
	});
	col->addWidget(m_strip);
	col->addWidget(m_notice);
	col->addWidget(m_picker);
	col->addWidget(m_suggest);
	/* REPLYING TO WHOM, said where the reply is written, with a way out
	 * (sec 1527); the placeholder alone hid it once a word was typed. */
	m_reply_row = new QWidget(this);
	m_reply_said = fzn_plain_label(m_reply_row);
	m_reply_said->setWordWrap(true);
	m_reply_cancel = new QPushButton(tr("Cancel"), m_reply_row);
	m_reply_cancel->setAccessibleName(tr("Cancel the reply"));
	{
		auto *bar = new QHBoxLayout(m_reply_row);
		fzn_no_margins(bar);
		bar->addWidget(m_reply_said, 1);
		bar->addWidget(m_reply_cancel);
	}
	m_reply_row->hide();
	m_staged_bar = new fzn_staged_bar(this);
	m_staged_hold = new fzn_staged_hold;
	m_staged_again = new QTimer(this);
	m_staged_again->setObjectName(QStringLiteral("staged_again"));
	m_staged_again->setSingleShot(true);
	m_staged_again->setInterval(15000);
	connect(m_staged_again, &QTimer::timeout, [this]() {
		sync_unkept();
		show_staged();
	});
	connect(m_staged_bar->button(), &QPushButton::clicked, [this]() { unstage(); });
	m_staged_bar->on_edit([this](const QString &path) { (void)edit_staged(path); });
	m_staged_bar->on_take_out([this](const QString &path) { (void)unstage(path); });
	connect(m_reply_cancel, &QPushButton::clicked, [this]() { reply_to(QByteArray()); });
	col->addWidget(m_reply_row);
	/* WHAT GOES WITH WHAT IS WRITTEN, next to it (sec 2290). */
	col->addWidget(m_staged_bar);
	/* THE MEMBERS AN `@` MAY NAME, next to where it is typed. */
	col->addWidget(m_names);
	/* A STICKER'S WORDS BEING WRITTEN, said with a way out (sec 1536). */
	m_words_row = new QWidget(this);
	m_words_said = fzn_plain_label(m_words_row);
	m_words_said->setWordWrap(true);
	{
		m_words_cancel = new QPushButton(tr("Cancel"), m_words_row);
		auto *bar = new QHBoxLayout(m_words_row);
		fzn_no_margins(bar);
		m_words_cancel->setAccessibleName(tr("Cancel the sticker"));
		bar->addWidget(m_words_said, 1);
		bar->addWidget(m_words_cancel);
		connect(m_words_cancel, &QPushButton::clicked, [this]() { end_sticker_words(); });
	}
	m_words_row->hide();
	col->addWidget(m_words_row);
	/* WHEN WHAT IS SENT NEXT GOES, sec 2186: another time chosen in a row of its own, and
	 * the time chosen said where the line is written, with a way out. */
	m_later_when = new fzn_later_when(this);
	col->addWidget(m_later_when);
	m_later_row = new QWidget(this);
	m_later_said = fzn_plain_label(m_later_row);
	m_later_said->setWordWrap(true);
	m_later_cancel = new QPushButton(tr("Cancel"), m_later_row);
	{
		auto *bar = new QHBoxLayout(m_later_row);
		fzn_no_margins(bar);
		m_later_cancel->setAccessibleName(tr("Cancel sending it later"));
		bar->addWidget(m_later_said, 1);
		bar->addWidget(m_later_cancel);
		connect(m_later_cancel, &QPushButton::clicked, [this]() { later_let_go(true); });
	}
	m_later_row->hide();
	col->addWidget(m_later_row);
	m_several = new fzn_several_bar(this);
	m_several->copy = [this]() {
		QApplication::clipboard()->setText(several_words());
		choose_no_more();
		m_notice->say(tr("Copied."));
	};
	m_several->forward = [this]() {
		QStringList lines;

		for (const int row : ticked())
			lines << choice_key(m_lines->item(row));
		(void)ask_send_on(lines);
	};
	m_several->let_go = [this]() { ask_delete_several(); };
	m_several->done = [this]() {
		/* ESCAPE ENDS WHAT WAS OPENED LAST: the page of whom to send to, and then the choosing. */
		if (m_send_on->opened())
			m_send_on->close_it();
		else
			choose_no_more();
	};
	col->addWidget(m_several);
	m_send_later = new QPushButton(tr("Later"), this);
	m_send_later->setAccessibleName(tr("Choose when it is to be sent"));
	m_send_later->setToolTip(tr("Send it later"));
	m_send_later->hide();
	connect(m_send_later, &QPushButton::clicked, [this]() { ask_when(m_send_later); });
	/* SEND HELD, or pressed with the other button, as Telegram and Google Messages have
	 * it. The press that opened it sends nothing. */
	m_send->setContextMenuPolicy(Qt::CustomContextMenu);
	connect(m_send, &QPushButton::customContextMenuRequested, [this](const QPoint &) {
		/* THE HOLD THAT HAS OPENED IT asks for it a second time on a touch screen; its
		 * release may have gone to the menu, so it is that hold only for a moment. */
		if (!m_send_held || m_send_held_at.elapsed() > 2 * FZN_HOLD_MS)
			ask_when(m_send);
	});
	m_send_hold = new QTimer(this);
	m_send_hold->setSingleShot(true);
	m_send_hold->setInterval(FZN_HOLD_MS);
	connect(m_send_hold, &QTimer::timeout, [this]() {
		if (!m_send->isDown() || !m_can_later)
			return;
		m_send_held = true;
		m_send_held_at.start();
		m_send->setDown(false);
		ask_when(m_send);
	});
	connect(m_send, &QPushButton::pressed, [this]() {
		m_send_held = false;
		m_send_hold->start();
	});
	connect(m_send, &QPushButton::released, [this]() { m_send_hold->stop(); });
	col->addLayout(write);

	connect(m_send, &QPushButton::clicked, [this]() {
		if (!m_send_held)
			send();
	});
	connect(m_stickers, &QPushButton::toggled, [this](bool on) { show_stickers(on); });
	qtkit_enter_key(m_text, Qt::EnterKeySend);
	connect(m_text, &qtkit_line_box::sent, this, [this]() { send(); });
	/* A FILE DROPPED ANYWHERE HERE, the line among it, which would take its
	 * address as words, and one pasted there. */
	setAcceptDrops(true);
	m_text->on_other([this](const QMimeData *what) { return offer_dropped(what); });
	connect(m_lines, &QListWidget::currentRowChanged, [this](int r) {
		/* CHOSEN WHEN LET GO, not as pressed (sec 2015): press_ended. */
		if (!m_pressing && !m_several->choosing())
			select_line(r);
	});
	qtkit_choose_by_screen_reader(m_lines, nullptr);
	connect(m_lines, &QListWidget::itemActivated,
	        [this](QListWidgetItem *item) {
		        /* THE ACTIVATION A DOUBLE CLICK BRINGS after its first click
		         * showed or played the line: one act, not two. */
		        if (m_lines->row(item) == m_tapped_row
		            && QDateTime::currentMSecsSinceEpoch() - m_tapped_at <= QApplication::doubleClickInterval())
			        return;
		        if (m_several->choosing()) {
			        (void)tick(m_lines->row(item));
			        return;
		        }
		        if (!show_picture(m_lines->row(item)) && !play_voice(m_lines->row(item)) && !play_line(m_lines->row(item)))
			        (void)open_line(m_lines->row(item));
	        });
	/* A TAP SHOWS A PICTURE AND PLAYS A VOICE MESSAGE (fuzzypickles'
	 * Android walk, item 6), as a phone's messengers do: activation alone
	 * wanted a double tap, which nobody gives a line. */
	connect(m_lines, &QListWidget::itemClicked, [this](QListWidgetItem *item) {
		const int row = m_lines->row(item);
		if (m_tapped_over) {
			m_tapped_over = false;
			return;
		}
		if (m_several->choosing()) {
			(void)tick(row);
			m_tapped_row = row;
			m_tapped_at = QDateTime::currentMSecsSinceEpoch();
			return;
		}
		/* A DOUBLE CLICK on a voice message plays it: its second neither holds it at once
		 * nor, while it is still read, has the host play it too. */
		if (row == m_tapped_row && voice_here(row)
		    && QDateTime::currentMSecsSinceEpoch() - m_tapped_at <= QApplication::doubleClickInterval())
			return;
		/* AND WHAT THE HOST PLAYS, sec 2015: a voice message this view
		 * cannot play itself -- a build with no Opus, a phone's -- is the
		 * host's to play, and a tap left it under the menu's Play. */
		if (show_picture(row) || play_voice(row) || play_line(row)) {
			m_tapped_row = row;
			m_tapped_at = QDateTime::currentMSecsSinceEpoch();
		}
	});
	m_record = new QPushButton(tr("Voice"), this);
	m_record->setAccessibleName(tr("Record a voice message"));
	connect(m_record, &QPushButton::clicked, [this]() {
		if (m_voice->recording())
			discard_voice();
		else
			(void)record_voice();
	});
	m_pictures = new pictures;
	m_pictures_look = new QTimer(this);
	m_pictures_look->setInterval(PICTURE_LOOK_MS);
	connect(m_pictures_look, &QTimer::timeout, [this]() {
		if (m_pictures->asked.isEmpty() || ++m_pictures->looks >= PICTURE_LOOKS)
			m_pictures_look->stop();
		draw_pictures();
	});
	/* SHOWN LARGE OVER THE VIEW, sec 1999: its name, Save and Back above it, so
	 * the way out is seen and not only known (fuzzypickles' media walk, item
	 * 12). The picture is a button, so a press, Space and a screen reader's
	 * double tap close it too. */
	m_large_box = new QWidget(this);
	m_large_box->setAutoFillBackground(true);
	m_large_box->hide();
	{
		auto *column = new QVBoxLayout(m_large_box);
		auto *bar = new QHBoxLayout;
		m_large_name = fzn_plain_label(m_large_box);
		m_large_name->setWordWrap(true);
		m_large_save = new QPushButton(tr("Save"), m_large_box);
		m_large_save->setAccessibleName(tr("Save the picture"));
		m_large_back = new QPushButton(tr("Back"), m_large_box);
		m_large_back->setAccessibleName(tr("Close the picture"));
		bar->addWidget(m_large_name, 1);
		bar->addWidget(m_large_save);
		bar->addWidget(m_large_back);
		column->addLayout(bar);
		m_large = new QPushButton(m_large_box);
		m_large->setFlat(true);
		m_large->setAccessibleName(tr("The picture shown large: press to close"));
		m_large->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
		column->addWidget(m_large, 1);
	}
	for (QWidget *w : { (QWidget *)m_large, (QWidget *)m_large_save, (QWidget *)m_large_back })
		w->installEventFilter(this);
	connect(m_large, &QPushButton::clicked, [this]() { close_picture(); });
	connect(m_large_back, &QPushButton::clicked, [this]() { close_picture(); });
	connect(m_large_save, &QPushButton::clicked, [this]() { (void)save_shown_picture(QString()); });
	connect(m_older, &QPushButton::clicked, [this]() { show_older(); });
	connect(m_below, &QPushButton::clicked, [this]() { m_lines->scrollToBottom(); });
	/* A LINE'S MENU, sec 1530: a right-click, or a long press where the
	 * platform makes one a context-menu request, as the conversations
	 * list does; through the host's hook, never a second window. */
	m_lines->setContextMenuPolicy(Qt::CustomContextMenu);
	connect(m_lines, &QListWidget::customContextMenuRequested, [this](const QPoint &at) { (void)open_line_menu(at); });
	/* A PRESS HELD, sec 1541: a phone's long press sends no context-menu
	 * request (fuzzypickles' 20261127T2324Z; the conversations list met it
	 * first, its sec 235), so a press held FZN_HOLD_MS without moving
	 * opens the menu where it began. Counted from when the press was made,
	 * not when the lines heard it (sec 2079): a finger's comes half a
	 * second late from qtkit 52cc439 on, and the menu came at 1.1 s. */
	m_hold = new QTimer(this);
	m_hold->setSingleShot(true);
	m_hold->setInterval(FZN_HOLD_MS);
	connect(m_hold, &QTimer::timeout, [this]() {
		/* THE LINE PRESSED, WHERE IT IS NOW (sec 1543). */
		for (int i = 0; i < m_lines->count(); i++)
			if (m_lines->item(i)->text() == m_hold_line) {
				(void)open_line_menu(m_lines->visualItemRect(m_lines->item(i)).center());
				return;
			}
	});
	/* A FILE, A POLL (sec 2272), somebody introduced (sec 2284), and a photo where the host can take one
	 * (fuzzypickles' Android walk, item 7): asked through the host's menu hook, as React's
	 * menu is (sec 1515). */
	connect(m_send_file, &QPushButton::clicked, [this]() {
		/* LATER IS HERE where the row has no place for its own button. */
		const bool offer_later = m_can_later && m_send_later->isHidden();
		QMenu menu;
		QAction *photo = m_take_photo ? menu.addAction(tr("Take a photo")) : nullptr;
		menu.addAction(tr("Choose a file"));
		QAction *poll = menu.addAction(tr("Ask in a poll"));
		QAction *introduce = m_contact.startsWith(QLatin1Char('@')) ? nullptr : menu.addAction(tr("Introduce a contact..."));
		QAction *when = offer_later ? menu.addAction(tr("Send later...")) : nullptr;
		menu.addSeparator();
		QAction *space = menu.addAction(tr("Files kept here..."));
		const QByteArray in = open_who();
		QAction *chosen = fzn_menu_exec(&menu, m_send_file, m_send_file->mapToGlobal(QPoint(0, m_send_file->height())));
		if (!chosen || in != open_who())
			return;
		if (chosen == when)
			ask_when(m_send_file);
		else if (chosen == photo)
			(void)photo_for(true);
		else if (chosen == poll)
			write_poll();
		else if (chosen == introduce)
			write_introduction();
		else if (chosen == space)
			show_space();
		else
			choose_files();
	});
	select_line(-1);
	m_title->setText(tr("No conversation is open."));
	m_send->setEnabled(false);
	m_older->setEnabled(false);
	m_find_open->setEnabled(false);
	m_send_file->setEnabled(false);
	m_record->setEnabled(false);
	fzn_tab_as_read(this);
}

fzn_conversation_view::~fzn_conversation_view()
{
	m_drafts->keep();
	/* A FILE SENT WHOSE LIST WAS NOT EMPTIED would be offered again: once more, unless the node has
	 * just been silent. */
	if (!m_drafts->holding())
		sync_unkept();
	delete m_drafts;
	delete m_saving;
	delete m_art;
	delete m_held;
	delete m_pictures;
	delete m_voice;
	qDeleteAll(m_kept);
	for (auto it = m_lent.cbegin(); it != m_lent.cend(); ++it)
		it.value()(it.key());
	delete m_staged_hold; /* after what was made here */
	delete m_copies;
	delete m_faces;
	delete m_rpc;
}

void fzn_conversation_view::set_now(uint32_t utc_s) { m_now = utc_s; }

/* WHERE WHAT IS TYPED IN THE OPEN CONVERSATION IS KEPT, sec 2162: by the
 * contact's key or the group's id, in hex, so that a rename moves nothing and
 * whoever is given the name next finds an empty line. Older builds kept it by
 * the name, `*before`. One whose key is not known, as the node did not answer or
 * two contacts have the name, is held here and written nowhere. */
QString fzn_conversation_view::draft_place(QString *before)
{
	const QByteArray key = typing_key();

	before->clear();
	if (m_contact.isEmpty())
		return QString();
	if (key.size() != 32)
		return QLatin1Char('?') + m_contact;
	*before = QStringLiteral("chat/") + m_contact;
	return QStringLiteral("chat/") + QString::fromLatin1(key.toHex());
}

bool fzn_conversation_view::open(const QString &contact)
{
	/* THE SAME NAME, ANOTHER'S NOW (sec 2162): the one open was renamed and
	 * somebody else given its name, so it is another conversation. */
	bool other = contact != m_contact;
	if (!other && m_typing_for == m_contact && m_typing_key.size() == 32) {
		const QByteArray was = m_typing_key;
		const bool group = m_typing_group;

		m_typing_for.clear();
		const QByteArray now = typing_key();
		other = now.size() == 32 && now != was;
		/* THE ONE LEFT is told the typing stopped, and what is typed kept as
		 * theirs, below. */
		m_typing_key = was;
		m_typing_group = group;
	}
	/* WHAT WAS TYPED STAYS WITH WHOM IT WAS TYPED TO, sec 1760: left in the
	 * line, it was one Return from going to somebody else. */
	if (other) {
		choose_no_more();
		/* AN EDIT ENDS WITH ITS CONVERSATION (sec 2015), as Cancel ends it:
		 * its words were kept as the draft of the one left, and the edit's
		 * end, after the next one's draft was put in, cleared that. */
		if (!m_edit_of.isEmpty())
			reply_to(QByteArray());
		/* AND SO DOES A TIME CHOSEN, the words of a waiting line with it. */
		later_let_go(!m_later_id.isEmpty());
		/* TYPING TO SOMEBODY ELSE NOW: the one left is told it stopped. */
		typing_stop();
		m_typing_key.clear();
		m_typing_for.clear();
		m_typing->hide();
		m_typing->clear();
		if (!m_words_pack.isEmpty())
			end_sticker_words();
		m_drafts->keep();
		m_suggest_soon->stop();
		m_suggest->clear();
		m_suggest->hide();
		/* THE LINES OF THE ONE LEFT GO WITH IT (sec 2015): the read of the
		 * next empties the list only when it is answered, so a refusal or
		 * silence left ada's lines under "With bob", the line being written
		 * going to bob -- and an open of nobody left them all. The refusal
		 * or the silence is said by the read. */
		m_chosen.clear();
		m_lines->clear();
		m_held->unread.clear();
		m_held->top.clear();
		m_held->read_to.clear();
		m_held->unread_n = m_held->counted = 0;
		m_held->go = m_held->seen = false;
		m_bubbles->looked_for.clear();
		m_find->close_it();
		m_line_people->close_it();
		m_poll->close_it();
		m_poll_ask->close_it();
		m_meet_pick->close_it();
		m_meet_ask->close_it();
		m_send_on->close_it();
		close_space();
		m_later->let_go();
		m_older->setEnabled(false);
		m_notice->clear();
		close_picture();
		close_picture_edit();
		m_pictures->reading.cancel();
		m_pictures->wanted.clear();
		m_pictures->asked.clear();
		m_pictures->here.clear();
		m_pictures->voice.cancel();
		m_voice->stop();
		m_playing_line.clear();
		if (m_voice->recording()) {
			discard_voice();
			m_notice->say(tr("What was being recorded for %1 was let go.").arg(fzn_conversation_name(m_contact)));
		}
		m_pictures->drawn.clear();
		m_pictures->looks = 0;
		m_pictures->fetches = -1;
		m_pictures->waits_said = false;
	}
	m_contact = contact;
	if (other) {
		QString before;
		const QString place = draft_place(&before);

		m_text->setText(m_drafts->open(place, before));
	}
	m_names->done();
	reply_to(QByteArray());
	/* A NODE THAT HAS JUST NOT ANSWERED is not waited for twice. */
	if (!m_drafts->unread()) {
		(void)sync_staged(open_who(), true);
		if (other)
			sync_unkept();
	}
	show_staged();
	/* A GROUP BY ITS NAME, as the list of conversations says it, not by
	 * its `@` address (fuzzypickles' Android walk, item 11). */
	look_checked();
	/* WHETHER THEY ARE TYPING, said as the conversation opens rather than at
	 * the watch's next look (sec 1785). */
	(void)look_typing();
	m_faces->look();
	draw_face();
	m_send->setEnabled(!contact.isEmpty());
	m_find_open->setEnabled(!contact.isEmpty());
	m_send_file->setEnabled(!contact.isEmpty());
	m_record->setEnabled(!contact.isEmpty());
	/* A MICROPHONE, ASKED FOR ONCE A CONVERSATION: one plugged in since is
	 * offered at the next. */
	if (!contact.isEmpty())
		look_records();
	/* OPENED, ITS NEWEST PAGE: the older ones asked again for. */
	m_held->of.clear();
	m_older_again->stop();
	/* BEFORE THE READ, which marks it read: then none is unread to list. */
	naming_ask();
	look_unread();
	const bool read = refresh();
	/* LAST, over what the read had to say: they were to be sent, and will not be. */
	say_staged_gone();
	return read;
}

/* WHETHER VOICE IS OFFERED. The first ask of a run loads the system's sound, which held the
 * window for seconds as the first conversation opened (sec 2208): looked at again once it is
 * loaded, and the button comes then. */
void fzn_conversation_view::look_records()
{
	if (!fzn_voice_message::ready() && !m_records_waits) {
		m_records_waits = true;
		fzn_voice_message::when_ready(this, [this]() {
			m_records_waits = false;
			look_records();
		});
	}
	if (m_voice->can_record() == m_records)
		return;
	m_records = !m_records;
	apply_touch();
}

/* HOW MANY WAIT HERE UNREAD, sec 2154, asked before the lines are, since
 * showing those marks them read. None new, and one opened again -- a phone
 * turned -- keeps what was said when it was opened first. */
void fzn_conversation_view::look_unread()
{
	const bool group = m_contact.startsWith(QLatin1Char('@'));
	const QByteArray key = group ? typing_key() : QByteArray();
	const QByteArray who = !group ? m_contact.toUtf8() : key.size() == 32 ? "@" + key.toHex() : QByteArray();
	size_t count = 0;
	int more = 0;

	if (who.isEmpty() || fzn_rpc_message_unread(&m_rpc->c, who.constData(), (size_t)who.size(), &count, &more) != FZN_RPC_OK
	    || !count)
		return;
	m_held->unread.clear();
	m_held->top.clear();
	m_held->counted = m_held->unread_n = (int)qMin(count, (size_t)INT_MAX);
	m_held->go = true;
	m_held->seen = false;
}

/* A LINE THAT IS ONE TO READ: come in, and not one shown on another, a reaction, an
 * edit or a vote, which the node does not count either (sec 1787). */
static bool to_read(const fzn_rpc_inbox_entry_t *l)
{
	return !l->outgoing && !fzn_message_folded(l->text, l->text_len);
}

/* THE FIRST UNREAD AMONG WHAT IS HELD, sec 2154, once per draw: of a count,
 * that many up from the newest line there was; of lines that came with nobody
 * to see them, the oldest after the one last read. `marking` where this draw
 * marks what it shows read. An answer of this user's ends it. */
void fzn_conversation_view::find_unread(bool marking)
{
	const QVector<fzn_rpc_group_line_t> &lines = m_held->lines;
	int top = 0, n = 0;

	if (m_held->counted && m_held->top.isEmpty() && !lines.isEmpty())
		m_held->top = id_of(&lines.first().line);
	while (!m_held->top.isEmpty() && top < lines.size() && id_of(&lines[top].line) != m_held->top)
		top++;
	for (int i = 0; m_held->unread_n && i < top && i < lines.size(); i++)
		if (lines[i].line.outgoing) {
			m_held->unread.clear();
			m_held->counted = m_held->unread_n = 0;
		}
	for (int i = top; m_held->counted && i < lines.size(); i++) {
		if (!to_read(&lines[i].line))
			continue;
		/* THE OLDEST THERE IS, where fewer are held than were counted. */
		if (++n == m_held->counted || !m_held->more)
			m_held->unread = id_of(&lines[i].line);
		if (n == m_held->counted)
			break;
	}
	if (!m_held->unread.isEmpty())
		m_held->counted = 0;
	/* COME WHILE NOBODY LOOKED: after what was read last. */
	if (!marking && !m_held->counted && !m_held->read_to.isEmpty() && (m_held->unread.isEmpty() || m_held->seen)) {
		QByteArray first;

		n = 0;
		for (int i = 0; i < lines.size() && !lines[i].line.outgoing && id_of(&lines[i].line) != m_held->read_to; i++)
			if (to_read(&lines[i].line)) {
				first = id_of(&lines[i].line);
				n++;
			}
		if (n) {
			m_held->unread = first;
			m_held->unread_n = n;
			m_held->top = id_of(&lines.first().line);
			m_held->seen = false;
		}
	}
}

/* THE LINES LET GO SINCE THE LAST FILL, deleted, cleared or faded here or on
 * another device (secs 2158 to 2160): `before` those held until now, newest
 * first. What was said of one goes with it: a reply being written to it, who has
 * read it, the way to it as one that names this user; and where the unread
 * begin, how far this user has read and the count below are of the lines left. */
void fzn_conversation_view::go_without(const QVector<fzn_rpc_group_line_t> &before)
{
	QSet<QByteArray> now, gone;
	int till = m_held->more ? 0 : before.size(), top = 0, unread = -1, below = 0, went = 0;

	for (const fzn_rpc_group_line_t &h : m_held->lines)
		now.insert(id_of(&h.line));
	/* ONE OLDER THAN WHAT IS HELD NOW is not known to be gone. */
	for (int i = 0; m_held->more && !m_held->lines.isEmpty() && i < before.size(); i++)
		if (id_of(&before[i].line) == id_of(&m_held->lines.last().line))
			till = i;
	for (int i = 0; i < till; i++)
		if (!now.contains(id_of(&before[i].line)))
			gone.insert(id_of(&before[i].line));
	if (gone.isEmpty())
		return;
	for (int i = 0; i < before.size(); i++) {
		const QByteArray id = id_of(&before[i].line);

		if (id == m_held->top)
			top = i;
		if (id == m_held->unread)
			unread = i;
		if (to_read(&before[i].line) && below < m_unseen) {
			below++;
			went += gone.contains(id);
		}
	}
	m_unseen -= went;
	if (unread >= 0) {
		m_held->unread.clear();
		for (int i = unread; i >= top; i--) {
			const QByteArray id = id_of(&before[i].line);

			if (!to_read(&before[i].line))
				continue;
			if (gone.contains(id))
				m_held->unread_n--;
			else if (m_held->unread.isEmpty())
				m_held->unread = id;
		}
		if (m_held->unread.isEmpty())
			m_held->unread_n = 0;
	}
	/* A PLACE AT ONE THAT WENT is at the next older that is left; where none is,
	 * all that is held came after it. */
	for (QByteArray *at : { &m_held->top, &m_held->read_to }) {
		int i = 0;

		while (i < before.size() && id_of(&before[i].line) != *at)
			i++;
		while (i < before.size() && gone.contains(id_of(&before[i].line)))
			i++;
		if (i < before.size())
			*at = id_of(&before[i].line);
	}
	for (int i = m_naming.size(); i-- > 0;)
		if (gone.contains(m_naming[i]) || (!m_held->more && !now.contains(m_naming[i])))
			m_naming.removeAt(i);
	if (gone.contains(m_people_of))
		m_line_people->close_it();
	if (gone.contains(m_reply_to) || gone.contains(m_edit_of)) {
		const bool edited = gone.contains(m_edit_of);

		/* WHAT IT WAS BEING CHANGED TO is this user's still, and stays in the
		 * box as a line of its own; its old words, unchanged, do not. */
		const QString words = changed_words();

		reply_to(QByteArray());
		if (!words.isEmpty())
			set_text(both_drafts(m_text->text(), words));
		m_notice->say(!edited            ? tr("The line you were answering is deleted.")
		              : words.isEmpty() ? tr("The line you were changing is deleted.")
		                                : tr("The line you were changing is deleted. What you wrote is kept here, as a line of "
		                                     "its own."));
	}
}

int fzn_conversation_view::unread_row() const
{
	for (int i = m_lines->count(); !m_held->unread.isEmpty() && i-- > 0;)
		if (m_lines->item(i)->data(ROLE_ID).toByteArray() == m_held->unread)
			return i;
	return -1;
}

/* EACH DAY SAID OVER ITS FIRST ROW, a call's too, and the unread over theirs
 * (sec 2154): a walk of the first `rows` of them, the older ones just put
 * there and the row they pushed down, a date worked out once a day. Said to a
 * screen reader with the row. */
void fzn_conversation_view::say_days(uint32_t now, int rows)
{
	const QDate today = QDateTime::fromSecsSinceEpoch((qint64)now).date();
	fzn_day_of day;

	for (int i = 0; i < rows && i < m_lines->count(); i++) {
		QListWidgetItem *item = m_lines->item(i);
		const QString said = day.moved(item->data(ROLE_AT).toLongLong()) ? fzn_day_words(day.day(), today) : QString(),
		              fresh = !m_held->unread.isEmpty() && item->data(ROLE_ID).toByteArray() == m_held->unread
		                              ? fzn_count_words(m_held->unread_n, "new line", "new lines") : QString();

		/* WRITTEN ONLY WHERE IT CHANGES: a write lays the row out again. */
		if (item->data(ROLE_DAY).toString() != said)
			item->setData(ROLE_DAY, said);
		if (item->data(ROLE_UNREAD).toString() != fresh)
			item->setData(ROLE_UNREAD, fresh);
		if (!said.isEmpty() || !fresh.isEmpty())
			item->setData(Qt::AccessibleDescriptionRole, over_line(i).join(QStringLiteral(", ")));
		else if (item->data(Qt::AccessibleDescriptionRole).isValid())
			item->setData(Qt::AccessibleDescriptionRole, QVariant());
	}
}

QStringList fzn_conversation_view::over_line(int row) const
{
	const QListWidgetItem *item = m_lines->item(row);
	QStringList out;

	for (const int role : { ROLE_DAY, ROLE_UNREAD })
		if (item && !item->data(role).toString().isEmpty())
			out << item->data(role).toString();
	return out;
}

/* WHEN, as a person reads it, in their own time: the time today, the date
 * before. */
static QString when_words(uint32_t now, uint64_t then)
{
	QDateTime at = QDateTime::fromSecsSinceEpoch((qint64)then);
	QDateTime today = QDateTime::fromSecsSinceEpoch((qint64)now);
	return at.date() == today.date() ? at.toString(QStringLiteral("HH:mm"))
	                                 : at.toString(QStringLiteral("yyyy-MM-dd HH:mm"));
}

/* WHAT A REFRESH SAYS WHEN ALL WENT WELL -- nothing, or that nothing has
 * been said -- put over a notice only where the last refresh put it, or
 * where there is none: the answer to the person's last act, or what the
 * chosen line offers, outlives the next poll (sec 1253, sec 1224's fault). */
static void refresh_quiet(fzn_notice_line *notice, const QString &text)
{
	if (notice->text().isEmpty() || notice->from_refresh())
		notice->say(text, true);
}

/* A PAGE OF THE OPEN CONVERSATION, newest first, after `*place` -- the
 * newest page from a place zeroed -- asked by the line the last page ended
 * at (sec 2006), so the node reads the page alone however deep. A group's
 * by its name, a contact's by theirs. */
bool fzn_conversation_view::ask_page(fzn_rpc_lines_place_t *place, QVector<fzn_rpc_group_line_t> *rows, int *more)
{
	auto *page = (fzn_rpc_group_line_t *)calloc(LINES_PAGE, sizeof(fzn_rpc_group_line_t));
	size_t count = 0, i;
	int rc;

	rows->clear();
	*more = 0;
	if (!page)
		return false;
	if (m_contact.startsWith(QLatin1Char('@'))) {
		const QByteArray name = m_contact.mid(1).toUtf8();

		rc = fzn_rpc_group_lines_after(&m_rpc->c, name.constData(), (size_t)name.size(), place, page, LINES_PAGE,
		                               &count, more);
	} else {
		auto *lines = (fzn_rpc_inbox_entry_t *)calloc(LINES_PAGE, sizeof(fzn_rpc_inbox_entry_t));
		const QByteArray who = m_contact.toUtf8();

		rc = lines ? fzn_rpc_inbox_lines_after(&m_rpc->c, who.constData(), (size_t)who.size(), place, lines,
		                                       LINES_PAGE, &count, more)
		           : FZN_RPC_ERR_STORAGE_IO;
		for (i = 0; lines && i < count; i++)
			page[i].line = lines[i];
		free(lines);
	}
	if (rc == FZN_RPC_OK)
		for (i = 0; i < count; i++)
			*rows << page[i];
	free(page);
	/* WHOM THEY NAME, sec 2156, by this user's names, here as they come: every
	 * reader of what is held -- a quote, an edit, a copy, a line sent on --
	 * then has the words as they are shown, and no keys. */
	for (fzn_rpc_group_line_t &g : *rows) {
		if (!fzn_rpc_names_somebody(&g.line))
			continue;
		const QVector<fzn_rpc_person_t> &who = people(false);
		const QByteArray you = tr("you").toUtf8();

		if (fzn_rpc_names_said(who.constData(), (size_t)who.size(), you.constData(), &g.line) && !g.line.outgoing)
			m_names_me.insert(id_of(&g.line));
	}
	return rc == FZN_RPC_OK;
}

/* THE OPEN GROUP'S PEOPLE, sec 2156, kept for it: asked again where `fresh` and
 * they were read a while ago, since members come and go. Not to be had, whom a
 * line names is said by its writer's word and the key's digits. */
#define PEOPLE_FRESH_MS 5000

const QVector<fzn_rpc_person_t> &fzn_conversation_view::people(bool fresh)
{
	const bool group = m_contact.startsWith(QLatin1Char('@'));

	if (m_people_for == m_contact && (!fresh || m_people_read.elapsed() < PEOPLE_FRESH_MS))
		return m_people;
	m_people.clear();
	m_people_for = m_contact;
	m_people_read.start();
	if (group) {
		const QByteArray name = m_contact.mid(1).toUtf8();
		fzn_rpc_person_t *all = nullptr;
		size_t n = 0;

		if (fzn_rpc_group_people(&m_rpc->c, name.constData(), (size_t)name.size(), &all, &n) == FZN_RPC_OK)
			for (size_t i = 0; i < n; i++)
				m_people << all[i];
		free(all);
	}
	return m_people;
}

/* `words` AS THEY GO TO THE OPEN CONVERSATION, sec 2156: with the members a
 * group's name marked. Empty where they and the marks are past `room` bytes. */
QByteArray fzn_conversation_view::marked(const QByteArray &words, int room)
{
	char out[FZN_MESSAGE_TEXT_MAX + 1u];
	QVector<const uint8_t *> chosen;

	if (words.size() > room || !m_contact.startsWith(QLatin1Char('@')) || !words.contains('@'))
		return words.size() > room ? QByteArray() : words;
	const QVector<fzn_rpc_person_t> &who = people(true);
	for (const QByteArray &key : m_names->chosen())
		chosen << (const uint8_t *)key.constData();
	const size_t n = fzn_rpc_names_mark(who.constData(), (size_t)who.size(), chosen.constData(), (size_t)chosen.size(),
	                                    words.constData(), (size_t)words.size(), out,
	                                    qMin((size_t)room + 1u, sizeof out));
	return QByteArray(out, (int)n);
}

/* THE LINES NOT YET READ THAT NAME THIS USER in the group just opened. */
void fzn_conversation_view::naming_ask()
{
	const QByteArray id = m_contact.startsWith(QLatin1Char('@')) ? typing_key() : QByteArray();
	size_t count = 0;

	m_naming.clear();
	m_names_me.clear();
	m_named->hide();
	if (id.size() != 32)
		return;
	QVector<fzn_rpc_naming_line_t> rows(64);
	for (int again = 0; again < 2; again++) {
		if (fzn_rpc_naming_lines(&m_rpc->c, rows.data(), (size_t)rows.size(), &count) != FZN_RPC_OK)
			return;
		if (count <= (size_t)rows.size())
			break;
		rows.resize((int)count);
	}
	/* NEWEST FIRST as they are listed, and gone through oldest first. */
	for (size_t i = qMin(count, (size_t)rows.size()); i-- > 0;)
		if (!memcmp(rows[(int)i].key, id.constData(), 32))
			m_naming << QByteArray((const char *)rows[(int)i].id, (int)sizeof rows[(int)i].id);
}

/* THOSE NOW IN SIGHT ARE COME TO, and the button says how many are left. */
void fzn_conversation_view::naming_seen()
{
	if (m_naming.isEmpty() && m_named->isHidden())
		return;
	const QRect sight = m_lines->viewport()->rect();

	for (int i = 0; isVisible() && !m_naming.isEmpty() && i < m_lines->count(); i++) {
		const QByteArray id = m_lines->item(i)->data(ROLE_ID).toByteArray();

		if (!id.isEmpty() && m_naming.contains(id) && m_lines->visualItemRect(m_lines->item(i)).intersects(sight))
			m_naming.removeAll(id);
	}
	m_named->setText(tr("You were named in %n line(s)", nullptr, (int)m_naming.size()));
	m_named->setVisible(!m_naming.isEmpty());
}

QString fzn_conversation_view::named() const { return m_named->isHidden() ? QString() : m_named->text(); }

bool fzn_conversation_view::show_named()
{
	if (m_naming.isEmpty())
		return false;
	const bool shown = show_line(m_naming.takeFirst());

	naming_seen();
	return shown;
}

/* ONE THE LISTING NAMES BY THE DIGITS OF A KEY is no contact. */
static bool by_digits(const QByteArray &writer) { return writer.size() == 16 && QByteArray::fromHex(writer).size() == 8; }

/* WHETHER A LINE IS A VOICE MESSAGE THAT CAME IN. */
static bool voice_came(const fzn_rpc_inbox_entry_t *l)
{
	fzn_attachment_t file;
	size_t len = 0;
	const char *own = l->outgoing ? nullptr : fzn_message_own_text(l->text, l->text_len, &len);

	return own && fzn_attachment_parse(own, len, &file) && fzn_attachment_voice(file.name, file.name_len);
}

/* ONE LINE'S ROW: its words, a reply's quote and its reactions from what
 * is held, who wrote it -- this user, the contact, or a group's member --
 * and where it has got to. */
QListWidgetItem *fzn_conversation_view::line_item(const fzn_rpc_group_line_t &h, const about_lines &about,
                                                  uint32_t now) const
{
	const fzn_rpc_inbox_entry_t *l = &h.line;
	char who[4u * FZN_RPC_PEER_NAME_MAX + 1u];
	QString writer = m_contact;

	if (about.group) {
		fzn_rpc_tty_escape(l->sender_name, l->sender_name_len, who, sizeof who);
		writer = told_apart(l, m_faces->writer(QString::fromUtf8(who)), about);
	}
	const QByteArray key = about.group ? key_of(l) : QByteArray();
	const bool blocked = about.group && !l->outgoing
	                     && (m_blocked->hides(l->sender_name, l->sender_name_len) || (!key.isEmpty() && m_blocked->holds(key)))
	                     && !m_held->unhidden.contains(id_of(l));
	int words_at = -1;
	const QString said = blocked ? fzn_blocked_people::said(true) : shown_words(l, about, &words_at);
	const QByteArray raw = raw_of(l, about);
	const bool kept = about.kept.contains(id_of(l));
	/* NOT HEARD YET, sec 2360, in words too. Of one that came before that was kept nothing is
	 * known, and nothing said. */
	const bool unheard = about.says_heard && !blocked && !about.heard.contains(id_of(l))
	                     && l->stime >= FZN_ATTACHMENT_HEARD_SINCE_MS / 1000u && voice_came(l);
	/* KEPT, said after where it has got to, by a word a screen reader reads too. */
	const qint64 due = l->outgoing ? about.late.value(id_of(l)) : 0;
	const QString state = state_words(l, about.group ? h.read_by : 0u)
	                      + (due ? tr(" (was to go %1)").arg(fzn_due_words(due, about.now_ms)) : QString())
	                      + (kept ? tr(" (kept)") : QString()) + (unheard ? tr(" (not heard yet)") : QString());
	/* A DEVICE TAKEN OUT IS NOT "You", sec 2043: what it sent in this user's name is said as its. */
	const bool taken_out = l->outgoing && l->state == FZN_RPC_LINE_TAKEN_OUT;
	/* WHERE THE WORDS BEGIN in the row, among marks that set them apart (sec 2370). */
	int row_words_at = words_at < 0 ? 0 : words_at;
	const QString said_in_row = fzn_own_way(said, &row_words_at);
	auto *item = new QListWidgetItem(QStringLiteral("%1 %2: %3")
	                                         .arg(when_words(now, l->stime),
	                                              taken_out     ? tr("A device you took out")
	                                              : l->outgoing ? tr("You")
	                                                            : fzn_own_way(writer),
	                                              said_in_row)
	                                 + state);
	/* SOMEBODY BLOCKED, sec 2293: that there is a line, and nothing of what it says or carries. */
	if (blocked) {
		const QString row = tr("%1 %2").arg(when_words(now, l->stime), said);

		item->setText(row);
		item->setData(ROLE_BLOCKED, true);
		item->setData(ROLE_WRITER, QByteArray(l->sender_name, (int)l->sender_name_len));
		item->setData(ROLE_WRITER_SAID, m_blocked->called(QByteArray(l->sender_name, (int)l->sender_name_len)));
		item->setData(ROLE_WRITER_KEY, key);
		item->setData(ROLE_ID, id_of(l));
		item->setData(ROLE_AT, (qulonglong)l->stime);
		item->setData(ROLE_IN, true);
		item->setData(ROLE_BODY, said);
		item->setData(ROLE_META, when_words(now, l->stime));
		item->setData(ROLE_ROW_SAYS, (int)row.size());
		return item;
	}
	item->setData(ROLE_TAKEN_OUT, taken_out);
	item->setData(ROLE_KEPT, kept);
	item->setData(ROLE_UNHEARD, unheard);
	if (about.group && !l->outgoing && l->sender_name_len) {
		item->setData(ROLE_WRITER, QByteArray(l->sender_name, (int)l->sender_name_len));
		item->setData(ROLE_WRITER_KEY, key);
		/* ONE WHO SAID NO NAME is called what the group's own page calls them. */
		item->setData(ROLE_WRITER_SAID, by_digits(writer.toUtf8()) ? tr("the member %1").arg(fzn_own_way(writer)) : writer);
	}
	item->setData(ROLE_ID, id_of(l));
	item->setData(ROLE_AT, (qulonglong)l->stime);
	item->setData(ROLE_UNSENT, l->state == FZN_RPC_LINE_UNSENT);
	item->setData(ROLE_REACTED, about.reactions.value(id_of(l)).contains(QByteArray("\001")));
	item->setData(ROLE_REACTIONS, !about.reactions.value(id_of(l)).isEmpty());
	/* THE FILE OF AN ANSWER TOO: sent in one, it was the reference it is sent as to everything
	 * that opens, saves, draws or sends on a file. */
	size_t own_len = 0;
	const char *own = fzn_message_own_text(l->text, l->text_len, &own_len);
	item->setData(ROLE_FILE, file_of(own, own_len));
	item->setData(ROLE_RAW, raw);
	fzn_message_poll_t poll;
	item->setData(ROLE_POLL, l->state != FZN_RPC_LINE_UNSENT && fzn_message_poll_parse(l->text, l->text_len, &poll) != 0);
	item->setData(ROLE_PERSON, l->state != FZN_RPC_LINE_UNSENT && !fzn_person_introduced(l->text, l->text_len).isEmpty());
	item->setData(ROLE_STICKER, sticker_of(l->text, l->text_len));
	uint32_t fade = 0;
	item->setData(ROLE_FADE, !l->outgoing && fzn_message_fade_parse(l->text, l->text_len, &fade) ? QVariant(fade + 1u)
	                                                                                            : QVariant());
	item->setData(ROLE_STICKER_TEXT, sticker_text_of(l->text, l->text_len));
	item->setData(ROLE_IN, !l->outgoing);
	item->setData(ROLE_BODY, l->outgoing || !about.group ? said : QStringLiteral("%1\n%2").arg(fzn_own_way(writer), said));
	item->setData(ROLE_META, when_words(now, l->stime) + state);
	item->setData(ROLE_ROW_SAYS, (int)(item->text().size() - state.size()));
	if (words_at < 0 && item->data(ROLE_FILE).toByteArray().isEmpty() && item->data(ROLE_STICKER).toByteArray().isEmpty())
		words_at = 0;
	if (words_at >= 0) {
		item->setData(ROLE_ROW_WORDS, (int)(item->text().size() - state.size() - said_in_row.size()) + row_words_at);
		item->setData(ROLE_BODY_WORDS, (int)(item->data(ROLE_BODY).toString().size() - said.size()) + words_at);
	}
	return item;
}

/* WHAT IS HELD, GATHERED: each line's words and what other lines say of it,
 * oldest first, over every page held. */
static void gather_held(const QVector<fzn_rpc_group_line_t> &held, bool group, const QHash<QByteArray, QString> &members,
                        about_lines *about)
{
	QVector<const fzn_rpc_inbox_entry_t *> oldest_first;

	about->group = group;
	/* THE MEMBERS AS WELL AS WHO WROTE: of two of one name the other may not have written yet. */
	for (auto m = members.constBegin(); group && m != members.constEnd(); ++m)
		if (!m->isEmpty() && m.key().count('\0') != m.key().size())
			about->called[m->toUtf8()] << m.key();
	for (const fzn_rpc_group_line_t &h : held)
		if (const QByteArray key = group ? key_of(&h.line) : QByteArray(); !key.isEmpty())
			about->called[QByteArray(h.line.sender_name, (int)h.line.sender_name_len)] << key;
	for (int i = held.size(); i-- > 0;)
		oldest_first << &held[i].line;
	gather(oldest_first, about);
}

/* EVERY LINE HELD, DRAWN, oldest at the top, with the calls among them;
 * and the conversation read at the newest that came in, where `mark`. The
 * node is asked nothing of the lines: they are what the pages gave. False
 * where the reader is to be put at the first unread instead of at the end,
 * more having come than the end shows, and nothing was marked (sec 2154). */
bool fzn_conversation_view::draw_held(bool mark, uint32_t now)
{
	const bool group = m_contact.startsWith(QLatin1Char('@'));
	const fzn_rpc_inbox_entry_t *newest_in = nullptr;
	about_lines about;

	about.hidden = m_hidden_file_words;
	about.kept = m_lines_kept;
	about.heard = m_lines_heard;
	about.says_heard = m_says_heard;
	about.late = m_later->late();
	about.now_ms = m_later->now_ms();
	gather_held(m_held->lines, group, m_typing_names, &about);
	/* THE LINE WHOSE STICKER PLAYS goes with them, sec 2209: it plays on in the one drawn
	 * in its place, which the choice made again finds, or ends with the line. */
	m_playing = nullptr;
	m_lines->clear();
	for (int i = m_held->lines.size(); i-- > 0;) {
		const fzn_rpc_inbox_entry_t *l = &m_held->lines[i].line;

		/* A REACTION IS SHOWN ON ITS LINE, never as one (sec 1282), an edit in it
		 * (sec 1783) and a vote in its poll (sec 2272). */
		if (fzn_message_folded(l->text, l->text_len))
			continue;
		m_lines->addItem(line_item(m_held->lines[i], about, now));
	}
	read_poll(about);
	/* THE CALLS AMONG THE LINES, a group's too (sec 1984); past the oldest
	 * shown only where every line is. */
	merge_calls(m_held->more, now);
	find_unread(mark);
	say_days(now, m_lines->count());
	bool at_end = true;
	if (m_held->go && !m_held->counted) {
		QListWidgetItem *first = m_lines->item(unread_row());

		m_held->go = false;
		m_lines->scrollToBottom();
		at_end = !m_follow || !first || m_lines->visualItemRect(first).top() >= 0;
		mark = mark && at_end;
	}
	m_older->setEnabled(m_held->more);
	for (int i = 0; i < m_held->lines.size() && !newest_in; i++)
		if (!m_held->lines[i].line.outgoing)
			newest_in = &m_held->lines[i].line;
	/* EMPTY, SAID KINDLY, as fuzzypickles' does (its sec 286): a blank
	 * page read as one still loading. */
	refresh_quiet(m_notice, !m_held->lines.isEmpty() ? QString()
	                        : group ? tr("No messages in %1 yet.").arg(fzn_own_way(m_contact.mid(1)))
	                                : tr("No messages with %1 yet. Say hello!").arg(fzn_own_way(m_contact)));
	if (newest_in && mark) {
		/* READ HERE IS READ EVERYWHERE: the node keeps the position and
		 * syncs it to this user's other devices (sec 528); a group's by its
		 * id, which no rename moves. Said, not failed, when the node will
		 * not take it -- the lines are shown either way. */
		QByteArray by = m_contact.toUtf8();
		if (group) {
			static fzn_rpc_group_list_resp_t groups;
			const QByteArray name = m_contact.mid(1).toUtf8();

			by.clear();
			if (fzn_rpc_group_list(&m_rpc->c, &groups) == FZN_RPC_OK)
				for (size_t i = 0; i < groups.count && by.isEmpty(); i++)
					if (groups.entries[i].name_len == (size_t)name.size()
					    && !memcmp(groups.entries[i].name, name.constData(), (size_t)name.size()))
						by = "@" + QByteArray((const char *)groups.entries[i].chat_id, 32).toHex();
		}
		if (by.isEmpty()
		    || fzn_rpc_message_read(&m_rpc->c, by.constData(), (size_t)by.size(), newest_in->commitment)
		               != FZN_RPC_OK)
			m_notice->say(tr("Shown, but not marked read: %1").arg(failed_words(m_rpc)), true);
	}
	if (mark && !m_held->lines.isEmpty()) {
		m_held->read_to = id_of(&m_held->lines.first().line);
		m_held->seen = true;
	}
	draw_stickers();
	draw_pictures();
	return at_end;
}

/* WHAT KEEPS A ROW CHOSEN ACROSS A REFRESH: a line's id, a call's start
 * and side -- never the row's words, which change as a line goes from
 * sending to delivered to read and as its time words turn into a date at
 * midnight (fuzzypickles, inbox 20261206T1537Z: a chosen line dropped
 * whenever its delivery state landed between a choice and a refresh). */
static QString choice_key(const QListWidgetItem *item)
{
	if (!item)
		return QString();
	const QByteArray id = item->data(ROLE_ID).toByteArray();
	if (!id.isEmpty())
		return QStringLiteral("line ") + QString::fromLatin1(id.toHex());
	if (item->data(ROLE_CALL).toBool())
		return QStringLiteral("call %1 %2")
		        .arg(item->data(ROLE_AT).toULongLong())
		        .arg(item->data(ROLE_IN).toBool() ? 1 : 0);
	return QStringLiteral("text ") + item->text();
}

/* THE LINES AGAIN, the line chosen kept by its key -- not its scroll,
 * which follows the newest line -- and with it what the notice offers
 * (sec 1253). A line no longer there takes its offer with it. */
/* A CALL UNDER WAY is no line of the conversation and moves no mark: looked at by itself. */
void fzn_conversation_view::look_going()
{
	const QByteArray key = typing_key();

	m_going->look(key, m_typing_group);
}

bool fzn_conversation_view::refresh()
{
	look_going();
	/* THE ONE SOMEBODY IS AT, by the keys, while they choose several. */
	const QString stands = m_several->choosing() ? choice_key(m_lines->currentItem()) : m_chosen;
	m_refreshing = true;
	const bool r = refresh_lines();
	m_refreshing = false;
	int at = -1;
	for (int i = 0; !stands.isEmpty() && i < m_lines->count() && at < 0; i++)
		if (choice_key(m_lines->item(i)) == stands)
			at = i;
	if (at >= 0) {
		/* CHOSEN AGAIN WHERE IT IS, NOT SCROLLED TO (fuzzypickles' Android
		 * walk, item 9): the reader's place is refresh_lines()'s, and a
		 * list scrolling to its current row took a reader at the newest
		 * line back to the one picked last -- each time a host opened the
		 * conversation again, as one does when the phone is turned. */
		const bool scrolls = m_lines->hasAutoScroll();
		m_lines->setAutoScroll(false);
		m_lines->setCurrentRow(at);
		m_lines->setAutoScroll(scrolls);
	} else if (!m_chosen.isEmpty()) {
		m_chosen.clear();
		/* Not long work's offer, which is its Stop (sec 1710). */
		if (m_notice->offering() && !working())
			m_notice->clear();
	}
	/* A FILE SENT FROM ANOTHER WINDOW is its line here now, and stands in the row no more. */
	if (r && !staged().isEmpty() && !m_picture_edit->opened()) {
		(void)sync_staged(open_who());
		show_staged();
	}
	show_ticks();
	/* TAKEN BACK, DELETED OR FADED while it plays: what is gone from here is not heard on. */
	if (r && (m_voice->playing() || m_voice->paused())) {
		const int on = voice_row();
		/* ON A PAGE FURTHER BACK than what is listed now, it is not known to be gone: opened
		 * anew, as at a turn of the phone, a conversation lists its newest page alone. */
		const bool further = on < 0 && m_held->more && m_lines->count()
		                     && m_lines->item(0)->data(ROLE_AT).toULongLong() >= m_playing_at;

		if (!further && (on < 0 || m_lines->item(on)->data(ROLE_FILE).toByteArray().isEmpty())) {
			m_voice->stop();
			m_playing_line.clear();
			m_notice->say_briefly(tr("The voice message that was played is gone from this conversation."));
		}
	}
	return r;
}

/* A PAST CALL IN A PERSON'S WORDS, from this user's side (sec 1255): the
 * client library's, so every client says one call alike (sec 1575). */
static QString call_words(fzn_rpc_t *rpc, const fzn_rpc_call_past_t &p, const QString &who,
                          QHash<QByteArray, QByteArray> &callers)
{
	/* A GROUP'S, `@NAME`, said as the group's (sec 1984), and who rang it
	 * by their contact name where the node says (sec 2054): "cy called
	 * everyone in Cabin", where it read "A call in Cabin". Each caller
	 * looked up once a fill. */
	const bool group = who.startsWith(QLatin1Char('@'));
	const QByteArray name = fzn_own_way(group ? who.mid(1) : who).toUtf8();
	char said[256 + 3 * FZN_RPC_PEER_NAME_MAX];
	QByteArray caller;

	if (group && p.has_caller && !p.out) {
		const QByteArray key((const char *)p.caller, sizeof(p.caller));
		auto known = callers.constFind(key);

		if (known == callers.constEnd()) {
			char found[FZN_RPC_PEER_NAME_MAX + 1] = "";

			fzn_rpc_user_name(rpc, p.caller, found, sizeof(found));
			known = callers.insert(key, QByteArray(found));
		}
		caller = *known;
	}
	if ((group ? fzn_rpc_call_past_group_caller_words(&p, name.constData(), fzn_own_way(QString::fromUtf8(caller)).toUtf8().constData(), said, sizeof(said))
	           : fzn_rpc_call_past_words(&p, name.constData(), said, sizeof(said)))
	    < 0)
		return QString();
	return QString::fromUtf8(said);
}

/* THE CALLS AMONG THE LINES, sec 1255: each placed by when it was rung,
 * after the lines before it; past the oldest line shown only where the
 * page holds every line. Never a line: not read, not marked, not
 * offered anything. A node that keeps no history adds none. A group's
 * conversation its calls too, asked by `@NAME` (sec 1984). */
void fzn_conversation_view::merge_calls(bool full, uint32_t now)
{
	fzn_rpc_call_past_t past[FZN_RPC_CALL_HISTORY_MAX];
	const QByteArray who = m_contact.toUtf8();
	QHash<QByteArray, QByteArray> callers;
	size_t n = 0, i;

	if (fzn_rpc_call_history(&m_rpc->c, who.constData(), (size_t)who.size(), past, FZN_RPC_CALL_HISTORY_MAX, &n)
	    != FZN_RPC_OK)
		return;
	const qulonglong oldest = full && m_lines->count() ? m_lines->item(0)->data(ROLE_AT).toULongLong() : 0u;
	for (i = 0; i < n; i++) {
		int at = m_lines->count();

		if (past[i].started < oldest)
			continue;
		while (at > 0 && m_lines->item(at - 1)->data(ROLE_AT).toULongLong() > past[i].started)
			at--;
		const QString said = call_words(&m_rpc->c, past[i], m_contact, callers);
		auto *item = new QListWidgetItem(QStringLiteral("%1 %2").arg(when_words(now, past[i].started), said));
		item->setData(ROLE_AT, (qulonglong)past[i].started);
		item->setData(ROLE_CALL, true);
		item->setData(ROLE_IN, !past[i].out);
		item->setData(ROLE_BODY, said);
		item->setData(ROLE_META, when_words(now, past[i].started));
		m_lines->insertItem(at, item);
	}
}

/* THE CALLS OF AN OLDER PAGE, sec 2006: rung before the first row shown
 * until now, at `rows`, and -- where older lines remain -- after the page's
 * oldest line, each placed among the page's `rows` by when it was rung. */
void fzn_conversation_view::merge_calls_between(int rows, uint32_t now)
{
	fzn_rpc_call_past_t past[FZN_RPC_CALL_HISTORY_MAX];
	const QByteArray who = m_contact.toUtf8();
	QHash<QByteArray, QByteArray> callers;
	size_t n = 0, i;

	if (rows <= 0
	    || fzn_rpc_call_history(&m_rpc->c, who.constData(), (size_t)who.size(), past, FZN_RPC_CALL_HISTORY_MAX, &n)
	               != FZN_RPC_OK)
		return;
	const qulonglong below = rows < m_lines->count() ? m_lines->item(rows)->data(ROLE_AT).toULongLong() : ~0ull;
	const qulonglong from = m_held->more ? m_lines->item(0)->data(ROLE_AT).toULongLong() : 0u;
	for (i = 0; i < n; i++) {
		int at = rows;

		if (past[i].started < from || past[i].started >= below)
			continue;
		while (at > 0 && m_lines->item(at - 1)->data(ROLE_AT).toULongLong() > past[i].started)
			at--;
		const QString said = call_words(&m_rpc->c, past[i], m_contact, callers);
		auto *item = new QListWidgetItem(QStringLiteral("%1 %2").arg(when_words(now, past[i].started), said));
		item->setData(ROLE_AT, (qulonglong)past[i].started);
		item->setData(ROLE_CALL, true);
		item->setData(ROLE_IN, !past[i].out);
		item->setData(ROLE_BODY, said);
		item->setData(ROLE_META, when_words(now, past[i].started));
		m_lines->insertItem(at, item);
		rows++;
	}
}

void fzn_conversation_view::mark_read_when(std::function<bool()> may) { m_may_mark = std::move(may); }

/* THE COMPOSER'S PICKER TOLD TOO, sec 1597: a pack kept or a file refused
 * there is this view's act, and a host can reach no picker inside it. */
void fzn_conversation_view::on_log(std::function<void(const QString &line)> log)
{
	m_picker->on_log(log);
	m_notice->on_said(std::move(log));
}

void fzn_conversation_view::set_title_shown(bool shown)
{
	m_title_shown = shown;
	m_title->setVisible(m_title_shown && !m_low);
	draw_face();
}

void fzn_conversation_view::set_watch_ms(int ms)
{
	if (ms <= 0) {
		m_watch->stop();
		return;
	}
	m_watch->start(ms);
}

/* WHETHER ALL THAT CHANGED among the newest page is a line come, or one's state:
 * none of `was` is gone from `now`, and the page is not as it was. */
static bool newer_alone(const QVector<fzn_rpc_group_line_t> &was, const QVector<fzn_rpc_group_line_t> &now)
{
	QSet<QByteArray> left;
	bool same = was.size() == now.size();

	for (int i = 0; i < now.size() && i < 2 * (int)LINES_PAGE; i++)
		left.insert(id_of(&now[i].line));
	for (int i = 0; i < was.size() && i < (int)LINES_PAGE; i++) {
		if (!left.contains(id_of(&was[i].line)))
			return false;
		same = same && !memcmp(was[i].line.commitment, now[i].line.commitment, sizeof was[i].line.commitment)
		       && was[i].line.state == now[i].line.state && was[i].read_by == now[i].read_by;
	}
	return !same;
}

/* THE OLDER PAGES HELD, READ AGAIN once the conversation has been quiet for
 * OLDER_AGAIN_MS, a page a turn so that the window answers meanwhile: a year's
 * lines are thirty of them (sec 2006). Begun anew by the next event, and let be
 * where a page is refused: what is held stands. */
#define OLDER_AGAIN_MS 1500
void fzn_conversation_view::older_later()
{
	m_held->again.clear();
	memset(&m_held->again_place, 0, sizeof m_held->again_place);
	m_older_again->start(OLDER_AGAIN_MS);
}

void fzn_conversation_view::older_again()
{
	QVector<fzn_rpc_group_line_t> page;
	int more = 0;

	if (m_held->of != m_contact || !ask_page(&m_held->again_place, &page, &more)) {
		m_held->again.clear();
		return;
	}
	m_held->again += page;
	if (more && !page.isEmpty() && m_held->again.size() < m_held->lines.size()) {
		m_older_again->start(0);
		return;
	}
	m_held->was = m_held->lines;
	m_held->lines = std::exchange(m_held->again, {});
	m_held->place = m_held->again_place;
	m_held->more = more != 0;
	(void)refresh();
}

void fzn_conversation_view::message_event(const QString &name)
{
	/* THE OPEN CONVERSATION NAMED, sec 2046: a member's reading moves no line and
	 * no line's state -- the newest line's mark stands while "(read by N)" on an
	 * older one of this user's moved -- nor does a line let go or faded further
	 * back, a contact's as a group's (sec 2158). So its lines are read again,
	 * where a look at the newest found nothing changed; and the older pages held,
	 * once it has been quiet a while, unless what changed is seen in the newest: a
	 * line come or delivered says nothing of those further back. */
	if (isVisible() && !m_contact.isEmpty()) {
		const QByteArray key = typing_key();

		if (!key.isEmpty() && name == QString::fromLatin1(key.toHex())) {
			const QVector<fzn_rpc_group_line_t> was = m_held->lines;

			(void)refresh();
			if (was.size() > (int)LINES_PAGE && !newer_alone(was, m_held->lines))
				older_later();
			return;
		}
	}
	(void)watch_now();
}

/* ---- typing, sec 1785 ---------------------------------------------------------
 *
 * WHILE THIS USER WRITES TO A CONTACT the node is told so, once and then every
 * FZN_RPC_TYPING_AGAIN_S while the words change, and told it stopped when the
 * box is emptied or another conversation is opened; a line sent ends it at the
 * other end by itself. Whether anything leaves this host is this user's
 * `message/typing`, which the node reads: the view says it each time alike. A
 * group's conversation is told as well (sec 1796), its words riding the
 * group's line rounds, when it has at most FZN_RPC_TYPING_GROUP_MAX members.
 *
 * THE CONTACT TYPING TO THIS USER, or the members typing in the group, are
 * shown under the lines, whatever this user sends. */
QByteArray fzn_conversation_view::typing_key()
{
	if (m_typing_for == m_contact)
		return m_typing_key;
	m_typing_for = m_contact;
	m_typing_key.clear();
	m_typing_group = false;
	m_typing_names.clear();
	if (m_contact.isEmpty())
		return m_typing_key;
	if (m_contact.startsWith(QLatin1Char('@'))) {
		fzn_rpc_group_show_resp_t show;
		const QByteArray name = m_contact.mid(1).toUtf8();

		memset(&show, 0, sizeof show);
		if (fzn_rpc_group_show(&m_rpc->c, name.constData(), (size_t)name.size(), &show) == FZN_RPC_OK) {
			m_typing_key = QByteArray((const char *)show.chat_id, 32);
			m_typing_group = true;
			for (size_t i = 0; i < show.member_count; i++)
				m_typing_names.insert(QByteArray((const char *)show.members[i].root_pubkey, 32),
				                      QString::fromUtf8(show.members[i].name, (int)show.members[i].name_len));
		}
		free(show.members);
		return m_typing_key;
	}
	m_typing_key = key_named(m_contact);
	return m_typing_key;
}

/* THE KEY OF THE ONE CONTACT, OR THE ID OF THE GROUP, that goes by `who`, asked
 * now; empty where there is none, or two contacts have the name. */
QByteArray fzn_conversation_view::key_named(const QString &who)
{
	const bool group = who.startsWith(QLatin1Char('@'));
	const QByteArray name = (group ? who.mid(1) : who).toUtf8();
	QByteArray key;
	int found = 0;

	if (group) {
		fzn_rpc_group_show_resp_t show;

		memset(&show, 0, sizeof show);
		if (fzn_rpc_group_show(&m_rpc->c, name.constData(), (size_t)name.size(), &show) == FZN_RPC_OK)
			key = QByteArray((const char *)show.chat_id, 32);
		free(show.members);
		return key;
	}
	/* ONE OPENED BY ITS KEY: a contact since removed. */
	if (name.size() == 64 && QByteArray::fromHex(name).toHex() == name)
		return QByteArray::fromHex(name);
	fzn_rpc_peer_list_resp_t peers;

	memset(&peers, 0, sizeof peers);
	if (fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
		for (size_t i = 0; i < peers.count; i++)
			if (peers.entries[i].name_len == (size_t)name.size()
			    && !memcmp(peers.entries[i].name, name.constData(), (size_t)name.size()) && found++ == 0)
				key = QByteArray((const char *)peers.entries[i].root_pubkey, 32);
	fzn_rpc_peer_list_release(&peers);
	/* A NAME TWO CONTACTS SHARE says nothing to either (sec 893). */
	return found == 1 ? key : QByteArray();
}

/* THE OPEN GROUP BY ITS ID AMONG THIS USER'S, under another name than the one
 * it was opened by: taken as the open one's, with the lines held, the reader's
 * place and what is typed, and told the host. Whether it was so. */
bool fzn_conversation_view::follow_name()
{
	fzn_rpc_group_list_resp_t groups;
	const QByteArray id = m_typing_group && m_typing_for == m_contact ? m_typing_key : QByteArray();
	QString now;

	if (id.size() != 32)
		return false;
	memset(&groups, 0, sizeof groups);
	if (fzn_rpc_group_list(&m_rpc->c, &groups) == FZN_RPC_OK)
		for (size_t i = 0; i < groups.count; i++)
			if (!memcmp(groups.entries[i].chat_id, id.constData(), 32))
				now = QStringLiteral("@")
				      + QString::fromUtf8(groups.entries[i].name, (int)groups.entries[i].name_len);
	free(groups.entries);
	if (now.size() < 2 || now == m_contact)
		return false;
	const QString was = m_contact;

	/* WHAT IS TYPED IS KEPT BY THE GROUP'S ID, sec 2162, and stays. */
	m_drafts->keep();
	m_contact = m_typing_for = now;
	if (m_held->of == was)
		m_held->of = now;
	if (m_place_for == was)
		m_place_for = now;
	look_checked();
	if (m_renamed)
		m_renamed(was, now);
	return true;
}

void fzn_conversation_view::typing_edited()
{
	const QByteArray key = typing_key();

	if (key.size() != 32)
		return;
	if (m_text->text().isEmpty()) {
		typing_stop();
		return;
	}
	/* ASKED ONCE IN THE TIME, told or not: a user whose typing is off is not
	 * asked about at every key. */
	if (m_typing_asked && m_typing_said.isValid()
	    && m_typing_said.elapsed() < 1000 * (qint64)FZN_RPC_TYPING_AGAIN_S)
		return;
	int sent = 0;

	if ((m_typing_group ? fzn_rpc_typing_group : fzn_rpc_typing)(&m_rpc->c, (const uint8_t *)key.constData(), 1,
	                                                           &sent)
	    != FZN_RPC_OK)
		return;
	m_typing_asked = true;
	m_typing_on = sent != 0;
	m_typing_said.start();
}

void fzn_conversation_view::typing_stop()
{
	m_typing_asked = false;
	if (!m_typing_on || m_typing_key.size() != 32)
		return;
	m_typing_on = false;
	(void)(m_typing_group ? fzn_rpc_typing_group : fzn_rpc_typing)(&m_rpc->c,
	                                                             (const uint8_t *)m_typing_key.constData(), 0,
	                                                             nullptr);
}

void fzn_conversation_view::picture_event(const QString &) { m_faces->picture_event(); }

void fzn_conversation_view::answer_binary(fzn_rpc_binary_answer_t answer, void *ctx) { m_faces->answer_binary(answer, ctx); }

void fzn_conversation_view::answer_binary_here(fzn_rpc_binary_answer_t answer, void *ctx)
{
	m_rpc->c.binary_answer = answer;
	m_rpc->c.binary_ctx = ctx;
}

QPixmap fzn_conversation_view::face(int px)
{
	const QByteArray key = typing_key();

	return key.size() == 32 && (!m_typing_group || m_faces->has(key)) ? m_faces->face(m_contact, key, px, devicePixelRatioF()) : QPixmap();
}

void fzn_conversation_view::on_face(std::function<void()> changed) { m_face_changed = std::move(changed); }

/* A GROUP'S where an admin gave it one (sec 2265), and else none, nor where the host's page names whom it is
 * with: it draws `face` itself. */
void fzn_conversation_view::draw_face()
{
	const QPixmap pm = m_title->isHidden() ? QPixmap() : face(2 * fontMetrics().height());

	m_face->setPixmap(pm);
	m_face->setAccessibleName(pm.isNull() ? QString() : tr("The picture of %1").arg(fzn_own_way(m_contact)));
	m_face->setVisible(!pm.isNull());
}

/* WHAT SOMEBODY IN THE GROUP CALLS THEMSELVES is another: the lines held are drawn again. */
void fzn_conversation_view::draw_names()
{
	if (m_names_drawn == m_faces->names_drawn())
		return;
	m_names_drawn = m_faces->names_drawn();
	if (m_contact.startsWith(QLatin1Char('@')) && m_lines->count())
		(void)refresh();
}

void fzn_conversation_view::typing_event(const QString &name)
{
	(void)name;
	(void)look_typing();
}

bool fzn_conversation_view::look_typing()
{
	const QByteArray key = typing_key();
	bool typing = false;
	QStringList who;

	if (key.size() == 32) {
		QVector<std::array<uint8_t, 32>> keys(8);
		size_t count = 0;
		int rc;

		while ((rc = m_typing_group
		                     ? fzn_rpc_typing_group_list(&m_rpc->c, (const uint8_t *)key.constData(),
		                                                 reinterpret_cast<uint8_t(*)[32]>(keys.data()),
		                                                 (size_t)keys.size(), &count)
		                     : fzn_rpc_typing_list(&m_rpc->c, reinterpret_cast<uint8_t(*)[32]>(keys.data()),
		                                           (size_t)keys.size(), &count))
		               == FZN_RPC_OK
		       && count > (size_t)keys.size())
			keys.resize((int)count);
		if (rc == FZN_RPC_OK)
			for (size_t i = 0; i < count; i++) {
				const QByteArray k((const char *)keys[(int)i].data(), 32);

				if (!m_typing_group) {
					typing |= k == key;
					continue;
				}
				/* A MEMBER THE ROSTER NAMES NOT, a stranger to this user. */
				const QString name = m_typing_names.value(k);
				const QString called = name.isEmpty() ? m_faces->called(k) : name;
				who << (called.isEmpty() ? tr("Someone") : called);
				typing = true;
			}
	}
	QString said;

	if (typing && !m_typing_group)
		said = tr("%1 is typing...").arg(fzn_own_way(m_contact));
	else if (who.size() == 1)
		said = tr("%1 is typing...").arg(fzn_own_way(who[0]));
	else if (who.size() == 2)
		said = tr("%1 and %2 are typing...").arg(fzn_own_way(who[0]), fzn_own_way(who[1]));
	else if (who.size() > 2)
		said = tr("Several people are typing...");

	if (said != m_typing->text()) {
		m_typing->setText(said);
		m_typing->setVisible(typing);
	}
	return typing;
}

QString fzn_conversation_view::typing_shown() const
{
	return m_typing->isVisible() || !m_typing->text().isEmpty() ? m_typing->text() : QString();
}

/* THE CALLS' MARK, sec 1255: each past call's id and outcome, as
 * merge_calls asks them. A call is among the lines but never a message, so
 * a watch of the messages alone showed one only when the conversation was
 * opened again (fuzzypickles' walk, 20261224T0251Z) -- on every host but
 * the one that rang off. Empty where the node keeps no history. */
QByteArray fzn_conversation_view::calls_now()
{
	fzn_rpc_call_past_t past[FZN_RPC_CALL_HISTORY_MAX];
	const QByteArray who = m_contact.toUtf8();
	QByteArray mark;
	size_t n = 0;

	if (fzn_rpc_call_history(&m_rpc->c, who.constData(), (size_t)who.size(), past, FZN_RPC_CALL_HISTORY_MAX, &n)
	    != FZN_RPC_OK)
		return mark;
	for (size_t i = 0; i < n; i++)
		mark += QByteArray(past[i].id) + (char)past[i].outcome;
	return mark;
}

/* THE NEWEST LINE'S MARK: one line asked, newest first -- its id and
 * state, and who read it in a group -- and the calls'. Empty when the node
 * did not answer, so a silent node refreshes nothing. */
QByteArray fzn_conversation_view::newest_now()
{
	const QByteArray mark = newest_line_now();

	return mark.isEmpty() ? mark : mark + '|' + calls_now();
}

QByteArray fzn_conversation_view::newest_line_now()
{
	QByteArray mark;

	if (m_contact.isEmpty())
		return mark;
	if (m_contact.startsWith(QLatin1Char('@'))) {
		fzn_rpc_group_line_t newest;
		size_t count = 0;
		const QByteArray name = m_contact.mid(1).toUtf8();

		if (fzn_rpc_group_lines(&m_rpc->c, name.constData(), (size_t)name.size(), &newest, 1, &count)
		    != FZN_RPC_OK)
			return mark;
		mark = "g";
		if (count)
			mark += QByteArray((const char *)newest.line.commitment, 16) + (char)newest.line.state
			        + QByteArray::number(newest.read_by) + (newest.line.text_len ? '+' : '-');
		return mark;
	}
	fzn_rpc_inbox_entry_t newest;
	size_t count = 0;
	const QByteArray who = m_contact.toUtf8();

	if (fzn_rpc_inbox_lines(&m_rpc->c, who.constData(), (size_t)who.size(), &newest, 1, &count) != FZN_RPC_OK)
		return mark;
	mark = "c";
	if (count)
		mark += QByteArray((const char *)newest.commitment, 16) + (char)newest.state
		        + (newest.text_len ? '+' : '-');
	return mark;
}

bool fzn_conversation_view::watch_now()
{
	const QByteArray now = newest_now();

	if (now.isEmpty() || now == m_newest_seen) {
		/* WHAT WAITS CHANGES ON ANOTHER DEVICE with no line of it: looked at now and then. */
		if (m_can_later && ++m_later_looks % LATER_LOOK_EVERY == 0) {
			read_later();
			change_too_late();
		}
		return false;
	}
	(void)refresh();
	return true;
}

/* THE READER'S PLACE KEPT across a refill, sec 1518: at the end, the end
 * again, as new lines arrive; scrolled up into the history, the line at
 * the top stays at the top. Every poll pulled a reader down to the newest
 * line (fuzzypickles' 0950Z item 1). A conversation newly opened starts
 * at its end. */
bool fzn_conversation_view::refresh_lines()
{
	QScrollBar *bar = m_lines->verticalScrollBar();
	const int was = bar->value();
	QByteArray top_id;
	QString top_text;

	/* THE LINES SHOWN ALREADY, in the conversation still open: one not
	 * among them that came in has arrived, and is said. */
	QHash<QByteArray, QString> shown; /* and how each stood */
	const bool same = m_place_for == m_contact && m_lines->count() > 0;
	for (int i = 0; same && i < m_lines->count(); i++)
		shown.insert(m_lines->item(i)->data(ROLE_ID).toByteArray(), m_lines->item(i)->data(ROLE_META).toString());
	if (m_place_for != m_contact || m_lines->count() == 0) {
		m_follow = true;
		m_unseen = 0;
		m_mark_owed = false;
	}
	const bool at_end = m_follow;
	/* WHAT WAS HERE, so the lines that came are known: their ids, and
	 * when the newest of them was written -- an older page shown is not
	 * lines that came. */
	QSet<QByteArray> had;
	qulonglong newest_at = 0;
	for (int i = 0; !at_end && i < m_lines->count(); i++) {
		const QListWidgetItem *it = m_lines->item(i);
		if (it->data(ROLE_CALL).toBool())
			continue;
		had.insert(it->data(ROLE_ID).toByteArray());
		newest_at = qMax(newest_at, it->data(ROLE_AT).toULongLong());
	}
	if (!at_end) {
		if (QListWidgetItem *top = m_lines->itemAt(4, 4)) {
			top_id = top->data(ROLE_ID).toByteArray();
			top_text = top->text();
		}
	}
	m_filling = true;
	const bool r = fill_lines();
	m_place_for = m_contact;
	m_newest_seen = r ? newest_now() : QByteArray();
	pin_now();
	/* SAID TO A SCREEN READER, the newest that arrived while it was open:
	 * a message arriving was silent to one (fuzzypickles' a11y walk). Its
	 * words given, as a screen reader is told nothing of a row by its
	 * index (sec 2045). Of several at once the last is said, and how many
	 * they are; and one of this user's that was found not to have got there
	 * (sec 2450), which was told by its row alone. */
	QString last, lost;
	int came = 0;
	const QString failed = state_said(true, FZN_RPC_LINE_NOT_DELIVERED, 0);
	for (int i = m_lines->count(); same && isVisible() && i-- > 0;) {
		const QListWidgetItem *it = m_lines->item(i);
		const QByteArray id = it->data(ROLE_ID).toByteArray();
		const QString read = it->data(Qt::AccessibleTextRole).toString();

		if (id.isEmpty() || it->data(ROLE_BLOCKED).toBool())
			continue;
		if (!it->data(ROLE_IN).toBool()) {
			if (lost.isEmpty() && shown.contains(id) && it->data(ROLE_META).toString().contains(failed)
			    && !shown.value(id).contains(failed))
				lost = read.isEmpty() ? it->text() : read;
			continue;
		}
		if (!shown.contains(id) && !came++)
			last = read.isEmpty() ? it->text() : read;
	}
	if (came > 1)
		last = tr("%n new lines. The last: %1", nullptr, came).arg(last);
	if (!lost.isEmpty() || came)
		qtkit_announce(m_lines, (lost + QLatin1Char('\n') + last).trimmed());
	if (at_end && m_follow) {
		m_lines->scrollToBottom();
		m_unseen = 0;
	} else if (at_end) {
		/* OPENED WHERE THE UNREAD BEGIN, sec 2154: they are more than the
		 * end shows, so there they would be marked read and not seen. */
		m_lines->scrollToItem(m_lines->item(unread_row()), QAbstractItemView::PositionAtTop);
		m_unseen = m_held->unread_n;
	} else {
		for (int i = 0; r && i < m_lines->count(); i++) {
			const QListWidgetItem *it = m_lines->item(i);
			if (it->data(ROLE_IN).toBool() && !it->data(ROLE_CALL).toBool()
			    && it->data(ROLE_AT).toULongLong() >= newest_at && !had.contains(it->data(ROLE_ID).toByteArray())) {
				m_unseen++;
				/* ONE THAT NAMES THIS USER has its own way to it too. */
				if (m_names_me.contains(it->data(ROLE_ID).toByteArray()))
					m_naming << it->data(ROLE_ID).toByteArray();
			}
		}
		int at = -1;
		for (int i = 0; i < m_lines->count() && at < 0; i++) {
			QListWidgetItem *it = m_lines->item(i);
			if (top_id.isEmpty() ? it->text() == top_text : it->data(ROLE_ID).toByteArray() == top_id)
				at = i;
		}
		/* THE TOP LINE GONE -- unsent, or past the page -- the scroll as
		 * it was. */
		if (at >= 0)
			m_lines->scrollToItem(m_lines->item(at), QAbstractItemView::PositionAtTop);
		else
			bar->setValue(was);
	}
	m_filling = false;
	m_below->setText(tr("%n new line(s) below", nullptr, m_unseen));
	m_below->setVisible(m_unseen > 0);
	naming_seen();
	/* LINES THAT ALL FIT NEVER MOVE THE BAR, sec 2282, so nothing else would
	 * tell that the end is in sight. */
	if (!m_follow)
		QTimer::singleShot(0, this, [this]() { end_in_sight(); });
	return r;
}

/* THE END IN SIGHT ALREADY with the reader taken to be further back: read, as
 * if it had been scrolled to. */
void fzn_conversation_view::end_in_sight()
{
	const QScrollBar *bar = m_lines->verticalScrollBar();

	if (m_follow || m_filling || !isVisible() || !m_lines->count() || bar->value() < bar->maximum())
		return;
	m_follow = true;
	back_at_end();
}

/* BACK AT THE END, sec 1518: the lines that came while the reader was
 * further back are in sight now, and read as they are -- a refresh marks
 * them, where the host allows. */
void fzn_conversation_view::back_at_end()
{
	m_unseen = 0;
	m_below->hide();
	if (!m_mark_owed)
		return;
	m_mark_owed = false;
	QTimer::singleShot(0, this, [this]() {
		if (m_follow)
			(void)refresh();
	});
}

/* WHETHER THEY ARE WHO THEY SAY, sec 2410, beside whose conversation it is, where this user
 * compared numbers with them: a word as quiet as a line's own, and none where they did not, as
 * most never do. */
void fzn_conversation_view::look_checked()
{
	const QByteArray key = m_contact.isEmpty() || m_contact.startsWith(QLatin1Char('@')) ? QByteArray() : typing_key().toHex();
	fzn_rpc_contact_check_t k;

	m_checked_s = key.size() == 64 && fzn_rpc_contact_check(&m_rpc->c, key.constData(), (size_t)key.size(), &k) == FZN_RPC_OK
	                      ? k.checked_s
	                      : 0;
	const QString who = fzn_conversation_name(m_contact);
	m_title->setText(m_contact.isEmpty() ? tr("No conversation is open.")
	                 : m_checked_s       ? tr("With %1 (checked)").arg(who)
	                                     : tr("With %1").arg(who));
	m_title->setToolTip(m_checked_s ? fzn_plain_tip(fzn_checked_words(who, m_checked_s)) : QString());
}

QString fzn_conversation_view::below() const { return m_below->isHidden() ? QString() : m_below->text(); }

bool fzn_conversation_view::fill_lines()
{
	/* READ ONLY WITH THE END IN SIGHT, sec 1518: lines that come while the
	 * reader is further back are marked when they get back there, not by
	 * the refill that brought them -- every device took them as read, and
	 * nobody had seen them (fuzzypickles' group week, item 5). */
	const bool allowed = !m_may_mark || m_may_mark();
	const bool mark = allowed && m_follow;

	if (allowed && !m_follow)
		m_mark_owed = true;
	if (m_contact.isEmpty())
		return false;
	/* WHOM THIS USER BLOCKED, whose lines in a group are not shown (sec 2293). */
	if (m_contact.startsWith(QLatin1Char('@')))
		m_can_block = m_blocked->read(m_rpc);
	else
		look_checked();
	const uint32_t now = m_now ? m_now : (uint32_t)time(NULL);
	fzn_rpc_lines_place_t place;
	QVector<fzn_rpc_group_line_t> page;
	const QVector<fzn_rpc_group_line_t> before = m_held->of != m_contact ? QVector<fzn_rpc_group_line_t>()
	                                             : m_held->was.isEmpty() ? m_held->lines
	                                                                     : m_held->was;
	int more = 0;

	/* THE NEWEST PAGE ALONE, sec 2006. */
	memset(&place, 0, sizeof place);
	/* REFUSED UNDER THE NAME IT HAD, sec 2142: a group an admin has renamed is
	 * asked again by its new one. */
	if (!ask_page(&place, &page, &more)
	    && !(m_rpc->c.answered && follow_name()
	         && (memset(&place, 0, sizeof place), ask_page(&place, &page, &more)))) {
		m_notice->say(failed_words(m_rpc), true);
		return m_rpc->c.answered;
	}
	read_kept();
	read_later();
	/* WHAT IS HELD OF OLDER PAGES KEPT, from the newest page's oldest line
	 * down: lines change near the end -- arrive, are delivered, read --
	 * and a page further back is what it was. Where the newest page does
	 * not reach what is held, more came than a page, and the older pages
	 * are let go, to be asked again. */
	int joined = -1;
	if (m_held->of == m_contact && more && !page.isEmpty()) {
		const QByteArray oldest = id_of(&page.last().line);

		for (int i = 0; i < m_held->lines.size() && joined < 0; i++)
			if (id_of(&m_held->lines[i].line) == oldest)
				joined = i;
	}
	if (joined >= 0) {
		for (const fzn_rpc_group_line_t &h : m_held->lines.mid(joined + 1))
			if (!m_held->let_go.contains(id_of(&h.line)))
				page << h;
		m_held->lines = page;
	} else {
		if (m_held->of != m_contact)
			m_held->unhidden.clear();
		m_held->of = m_contact;
		m_held->lines = page;
		m_held->place = place;
		m_held->more = more != 0;
	}
	m_held->let_go.clear();
	m_held->was.clear();
	go_without(before);
	change_too_late();
	/* BACK TO THE FIRST UNREAD, sec 2154, a few pages at the most: past them
	 * the end is shown, and the count says how many there are. */
	find_unread(mark);
	for (int pages = 1; m_held->counted && m_held->go && m_held->more && pages < UNREAD_PAGES; pages++) {
		if (!ask_page(&m_held->place, &page, &more))
			break;
		m_held->lines += page;
		m_held->more = more != 0;
		find_unread(mark);
	}
	if (m_held->counted)
		m_held->go = false;
	read_heard(0);
	if (!draw_held(mark, now)) {
		m_follow = false;
		m_mark_owed = true;
	}
	return true;
}

void fzn_conversation_view::set_text(const QString &text)
{
	m_text->setText(text);
	m_drafts->edited();
}

bool fzn_conversation_view::send()
{
	if (m_voice->recording())
		return send_voice();
	/* A PICTURE STILL BEING CHANGED IS NOT SENT AS IT WAS, sec 2302: what was to be cut off or
	 * covered would go with it. */
	if (m_picture_edit->opened()) {
		m_edit_first = m_picture_edit->making() ? tr("The changed picture is still being made. Nothing was sent yet.")
		                                        : tr("The picture is still being edited. Press Done or Cancel first.");
		m_notice->say(m_edit_first);
		return false;
	}
	if (!same_person())
		return false;
	/* THE LINE IS A STICKER'S WORDS (sec 1536): the sticker sent with
	 * them, as drawn when they are left empty. */
	if (!m_words_pack.isEmpty()) {
		char ref[FZN_STICKER_REF_SENT_MAX + 1];
		size_t ref_len = 0;
		const QByteArray w = m_text->text().trimmed().toUtf8();

		if ((w.isEmpty() ? fzn_rpc_sticker_reference(&m_rpc->c, m_words_pack.constData(),
		                                             (size_t)m_words_pack.size(), m_words_id, ref, sizeof ref,
		                                             &ref_len)
		                 : fzn_rpc_sticker_reference_words(&m_rpc->c, m_words_pack.constData(),
		                                                   (size_t)m_words_pack.size(), m_words_id, w.constData(),
		                                                   (size_t)w.size(), ref, sizeof ref, &ref_len))
		            != FZN_RPC_OK) {
			m_notice->say(failed_words(m_rpc));
			return false;
		}
		if (!send_as_reply(QByteArray(ref, (int)ref_len)))
			return false;
		end_sticker_words();
		later_done();
		refresh();
		return true;
	}
	/* A FILE THAT WAITS, its words changed (sec 2290): the same file with these. */
	const bool file_later = !m_later_id.isEmpty() && !m_change_file.isEmpty();
	if (file_later) {
		char out[FZN_MESSAGE_TEXT_MAX + 1u];
		QByteArray words;

		if (!words_for_file(&words))
			return false;
		const size_t n = fzn_message_caption_write(m_change_file.constData(), (size_t)m_change_file.size(), words.constData(),
		                                           (size_t)words.size(), out, sizeof out);
		if (!send_as_reply(QByteArray(out, (int)n)))
			return false;
	} else if (m_staged_bar->isHidden() ? !send_words(m_text->text()) : !send_staged()) {
		return false;
	}
	line_sent();
	return true;
}

/* THE LINE WRITTEN HAS GONE: the box emptied, and all that went with it. */
void fzn_conversation_view::line_sent()
{
	/* THE LINE ENDS THE TYPING at the other end (sec 1785): its box emptied
	 * says nothing more. */
	m_typing_on = m_typing_asked = false;
	m_text->clear();
	end_change();
	m_names->done();
	m_drafts->keep();
	/* THE STICKERS SUGGESTED FOR IT go with it, sec 1757: a clear is no edit,
	 * so nothing asked for them again. */
	m_suggest_soon->stop();
	suggest_now();
	later_done();
	refresh();
}

/* WHAT IS IN THE BOX AS THE WORDS OF A FILE, whom they name marked: false, said, where they
 * are too long for one line with a file in it. Cut in two, the second would be a line of its
 * own under nothing, so the person shortens them. */
bool fzn_conversation_view::words_for_file(QByteArray *out)
{
	QByteArray text = m_text->text().trimmed().toUtf8();
	const int most = (int)FZN_ATTACHMENT_WORDS_MAX;

	*out = marked(text, most);
	if (text.isEmpty() || !out->isEmpty())
		return true;
	QString shorter = QString::fromUtf8(text);
	const int all = (int)shorter.size();
	/* BY BYTES FIRST, which is nothing to count, and then by what the marks take. */
	while (!shorter.isEmpty() && shorter.toUtf8().size() > most)
		shorter.chop(qMax(1, (int)(shorter.toUtf8().size() - most) / 4));
	while (!shorter.isEmpty() && marked(shorter.toUtf8(), most).isEmpty())
		shorter.chop(1);
	const int over = all - (int)shorter.size();

	m_notice->say(m_change_file.isEmpty()
	                      ? tr("That is too long to go with a file, by %n letter(s). Shorten it, or remove the file and send the "
	                           "words by themselves.",
	                           nullptr, over)
	                      : tr("That is too long to go with a file, by %n letter(s).", nullptr, over));
	return false;
}

/* THE FILES CHOSEN FOR THIS CONVERSATION, kept beside it as its draft is (sec 2290). */
QStringList fzn_conversation_view::staged() { return m_staged.value(open_who()); }

/* THIS WINDOW'S LIST AND THE NODE'S MADE ONE, sec 2320: read each time, as another window of this
 * user may have sent a file since or staged one more. What this one added is added and what it took
 * out is taken out; what the node had and has no more, another window sent or took out. False
 * where the node is silent, which is tried again on a clock: a list not emptied after a send would
 * offer the file again. Where it refuses, the files are here alone for as long.
 *
 * WHAT ANOTHER WINDOW MADE -- a picture pasted or changed, a host's copy -- goes with that window,
 * and stays in the list, not shown here, while it lives. */
bool fzn_conversation_view::sync_staged(const QByteArray &who, bool saying)
{
	const QByteArray key = QByteArray::fromHex(who.startsWith('@') ? who.mid(1) : who);
	const bool open = who == open_who();
	QVector<fzn_staged_file> held, out;
	QStringList has, kept, now;

	if (key.size() != 32)
		return false;
	const int said = fzn_staged_read(&m_rpc->c, key, &held);
	if (said != 1) {
		m_staged_unkept.insert(who);
		m_staged_again->start();
		/* REFUSED, or not to be read: what is staged here stays as it is, and may be sent. Taken for
		 * an empty list, it emptied the row without a word, and the words went without their file. */
		if (said < 0 && open && m_staged.contains(m_contact.toUtf8()))
			m_staged[who] += m_staged.take(m_contact.toUtf8());
		return said < 0;
	}
	const QStringList base = m_staged_base.value(who);
	/* AND THOSE CHOSEN while there was only the name. */
	const QStringList here = m_staged.value(who) + (open ? m_staged.take(m_contact.toUtf8()) : QStringList());
	for (const fzn_staged_file &f : std::as_const(held)) {
		if (!f.by.isEmpty() && f.by != m_staged_hold->name() && fzn_staged_hold::held(f.by)) {
			out << f;
			continue;
		}
		has << f.path;
		if (base.contains(f.path) && !here.contains(f.path))
			continue; /* taken out here, or sent */
		if (here.contains(f.path) || fzn_picked_readable(f.path))
			kept << f.path;
		else if (open && saying)
			m_staged_gone << fzn_attachment_name_shown(qtkit_picked_name(f.path));
		else
			out << f; /* said as its conversation is opened */
	}
	/* IN THE ORDER THEY ARE HERE where nothing else changed them: one edited keeps its place. */
	if (has != base)
		now = kept;
	for (const QString &path : here)
		if (!now.contains(path) && (has == base || !base.contains(path)))
			now << path;
	if (now.isEmpty())
		m_staged.remove(who);
	else
		m_staged.insert(who, now);
	for (const QString &path : std::as_const(now))
		out << fzn_staged_file{ path, m_kept.contains(path) || m_lent.contains(path) ? m_staged_hold->name() : QString() };
	m_staged_base.insert(who, has);
	m_staged_unkept.remove(who);
	if (out == held)
		return true;
	const int rc = fzn_staged_write(&m_rpc->c, key, out);
	if (rc == FZN_RPC_ERR_SEND_FAILED || rc == FZN_RPC_ERR_TIMEOUT) {
		m_staged_unkept.insert(who);
		m_staged_again->start();
		return false;
	}
	if (rc == FZN_RPC_OK)
		m_staged_base.insert(who, now);
	return true;
}

/* WHAT THE NODE HAS NOT HAD, given to it; silent still, and the rest wait for the clock. */
void fzn_conversation_view::sync_unkept()
{
	const QSet<QByteArray> those = m_staged_unkept;

	for (const QByteArray &who : those)
		if (!sync_staged(who))
			return;
}

void fzn_conversation_view::say_staged_gone()
{
	if (!m_staged_gone.isEmpty())
		m_notice->say(m_staged_gone.size() == 1
		                      ? tr("%1 was ready to be sent and is no longer here. Choose it again to send it.").arg(fzn_own_way(m_staged_gone[0]))
		                      : tr("%n file(s) that were ready to be sent are no longer here: %1. Choose them again to send them.",
		                           nullptr, (int)m_staged_gone.size())
		                                .arg(QLocale().createSeparatedList(fzn_own_ways(m_staged_gone))));
	m_staged_gone.clear();
}

void fzn_conversation_view::set_staged(const QByteArray &who, const QStringList &paths)
{
	if (paths.isEmpty())
		m_staged.remove(who);
	else
		m_staged.insert(who, paths);
	(void)sync_staged(who);
}

QString fzn_conversation_view::staged_said() const { return m_staged_bar->said(); }

/* WHILE THE BOX HOLDS SOMETHING ELSE -- a line being changed, a sticker's words -- what is
 * written does not go with them, and nothing says it does. */
void fzn_conversation_view::show_staged()
{
	if (!m_staged_bar)
		return;
	m_staged_bar->say(m_contact.isEmpty() || m_picture_edit->opened() || !m_edit_of.isEmpty() || !m_later_id.isEmpty() || !m_words_pack.isEmpty()
	                          ? QStringList()
	                          : staged());
}

/* FILES TO GO WITH WHAT IS WRITTEN NEXT, `who` the conversation they were chosen in: another
 * may be open by the time a dialog or a camera is done. */
bool fzn_conversation_view::stage_for(const QByteArray &who, const QString &named, const QStringList &paths)
{
	/* FIRST WHAT ANOTHER WINDOW DID: one sent there and chosen again here goes again. */
	(void)sync_staged(who, true);
	QStringList now = m_staged.value(who);

	for (const QString &p : paths)
		if (!p.isEmpty() && !now.contains(p))
			now << p;
	if (who.isEmpty() || now.isEmpty())
		return false;
	set_staged(who, now);
	if (who != open_who()) {
		m_notice->say(tr("What was chosen for %1 is kept there, and not sent yet.").arg(fzn_conversation_name(named)));
		return true;
	}
	/* AN OFFER TO SEND THE LAST ONE AGAIN is not about these. */
	m_notice->clear();
	say_staged_gone();
	show_staged();
	fzn_type_here(m_text);
	return true;
}

bool fzn_conversation_view::stage_files(const QStringList &paths)
{
	return !m_contact.isEmpty() && stage_for(open_who(), m_contact, paths);
}

/* THE PAGE PUT AWAY FOR SOMETHING ELSE, and what was done on it with it, which is said: the
 * picture is staged as it was. */
void fzn_conversation_view::close_picture_edit()
{
	const bool lost = m_picture_edit->changed();

	m_picture_edit->close_it();
	if (lost)
		m_notice->say(tr("The changes to %1 were not kept.").arg(fzn_own_way(fzn_attachment_name_shown(qtkit_picked_name(m_editing)))));
}

bool fzn_conversation_view::edit_staged(const QString &path)
{
	if (!staged().contains(path))
		return false;
	close_pages();
	close_picture();
	/* ONE CHANGED BEFORE IS CHANGED FROM WHAT IT WAS, so that what was cut off or covered can be
	 * had back until it goes; where that is gone, from what there is. */
	const changed_picture was = m_changed.value(path);
	m_editing = path;
	m_notice->clear();
	if ((!was.from.isEmpty() && m_picture_edit->open(was.from, was.steps)) || m_picture_edit->open(path))
		return true;
	m_notice->say(tr("%1 could not be read.").arg(fzn_own_way(fzn_attachment_name_shown(qtkit_picked_name(path)))));
	return false;
}

/* THE NEW FILE STAGED IN THE OLD ONE'S PLACE; none, and the picture is as it was chosen. */
void fzn_conversation_view::picture_changed(const QVector<fzn_picture_steps> &steps, fzn_picture_made *made)
{
	const QString from = m_changed.contains(m_editing) ? m_changed.value(m_editing).from : m_editing;
	QStringList now = staged();
	const qsizetype at = now.indexOf(m_editing);

	if (at < 0)
		return;
	/* ONE MADE BEFORE is let go of, and not what it was made of. */
	if (m_editing != from) {
		m_changed.remove(m_editing);
		delete m_kept.take(m_editing);
	}
	now[at] = made ? made->path : from;
	if (made) {
		m_changed.insert(made->path, { from, steps });
		m_kept.insert(made->path, made->dir.release());
	}
	set_staged(open_who(), now);
}

void fzn_conversation_view::unstage()
{
	close_picture_edit();
	/* WHAT THIS VIEW MADE, a picture pasted, goes with it. */
	const QStringList were = staged();
	set_staged(open_who(), QStringList());
	for (const QString &p : were) {
		m_tries.remove(qMakePair(m_contact, p));
		let_go(p);
	}
	show_staged();
	m_text->setFocus(Qt::OtherFocusReason); /* keyboard-not: put away, not to type */
}

bool fzn_conversation_view::unstage(const QString &path)
{
	QStringList now = staged();

	if (!now.removeOne(path))
		return false;
	if (m_editing == path && m_picture_edit->opened())
		close_picture_edit();
	set_staged(open_who(), now);
	m_tries.remove(qMakePair(m_contact, path));
	let_go(path);
	show_staged();
	if (staged().isEmpty())
		m_text->setFocus(Qt::OtherFocusReason); /* keyboard-not: put away, not to type */
	return true;
}

/* PREPARED AS THE PERSON WOULD HAVE, in the conversation they chose: seen there among its lines,
 * which says to whom it goes better than a name in a list does. */
bool fzn_conversation_view::share_in(const QString &conversation, const QStringList &files, const QString &words,
                                     std::function<void(const QString &path)> over)
{
	QStringList here;

	for (const QString &p : files)
		if (!p.isEmpty() && fzn_picked_readable(p))
			here << p;
	if (conversation.isEmpty() || (here.isEmpty() && words.trimmed().isEmpty()))
		return false;
	QString said;
	if (conversation != m_contact) {
		(void)open(conversation);
		said = m_notice->text();
	}
	close_pages();
	close_picture();
	/* THE BOX MAY BE LENT, to a line being changed or a sticker: what is shared is a line of its
	 * own, and a change half made is not it. */
	const bool changing = !changed_words().isEmpty() || !m_later_id.isEmpty();
	if (!m_edit_of.isEmpty())
		reply_to(QByteArray());
	if (!m_later_id.isEmpty())
		later_let_go(true);
	if (!m_words_pack.isEmpty())
		end_sticker_words();
	if (over)
		for (const QString &p : std::as_const(here))
			m_lent.insert(p, over);
	(void)stage_for(open_who(), m_contact, here);
	if (!words.trimmed().isEmpty())
		set_text(both_drafts(m_text->text(), words));
	if (changing)
		m_notice->say(tr("The line you were changing is left as it was."));
	else if (!said.isEmpty())
		m_notice->say(said); /* what the opening had to say, and the staging put away */
	fzn_type_here(m_text);
	return true;
}

QStringList fzn_conversation_view::picked_files()
{
	return m_pick_files ? m_pick_files() : QFileDialog::getOpenFileNames(this, tr("Send files"));
}

void fzn_conversation_view::choose_files()
{
	/* WHOM IS SETTLED BEFORE THE DIALOG, which may stand open for long. */
	const QByteArray who = open_who();
	const QString named = m_contact;
	const QStringList paths = picked_files();

	(void)stage_for(who, named, paths);
}

static QString caption_place(const QString &conversation, const QString &path)
{
	return conversation + QLatin1Char('\n') + path;
}

/* WHAT IS STAGED SENT, the words with the first of it: each file is a line, and words
 * under every one would be said as often as there are files. */
bool fzn_conversation_view::send_staged()
{
	const QStringList files = staged();
	const QString to = m_contact;
	QByteArray words;

	/* SENT FROM ANOTHER WINDOW MEANWHILE, or taken out there: not a second time, and what is left
	 * is looked at before it goes. What was added there is not seen here yet, and waits. */
	if (typing_key().size() == 32) {
		if (!sync_staged(open_who())) {
			m_notice->say(failed_words(m_rpc));
			return false;
		}
		const QStringList left = staged();
		QStringList went;
		for (const QString &f : files)
			if (!left.contains(f))
				went << fzn_attachment_name_shown(qtkit_picked_name(f));
		if (!went.isEmpty()) {
			show_staged();
			m_notice->say(went.size() == 1
			                      ? tr("%1 was sent or taken out in another window. Nothing was sent now.").arg(fzn_own_way(went[0]))
			                      : tr("%n file(s) were sent or taken out in another window: %1. Nothing was sent now.", nullptr,
			                           (int)went.size())
			                                .arg(QLocale().createSeparatedList(fzn_own_ways(went))));
			return false;
		}
	}
	if (!words_for_file(&words))
		return false;
	/* A DAMAGED PICTURE SAID WHILE THE WORDS ARE STILL IN THE BOX: an offer passed by took
	 * them with it. */
	if (files[0] != m_damaged_sent && fzn_picture_file_damaged(files[0])) {
		const QByteArray who = open_who();
		const QString first = files[0];

		m_notice->offer(tr("%1 is damaged: part of the picture is missing.").arg(fzn_own_way(qtkit_picked_name(first))),
		                tr("Send it anyway"), [this, who, first]() {
			                if (who != open_who() || staged().value(0) != first)
				                return;
			                m_damaged_sent = first;
			                (void)send();
		                });
		return false;
	}
	QStringList rest = staged();
	for (const QString &f : files)
		rest.removeAll(f);
	set_staged(open_who(), rest);
	show_staged();
	mean(to, typing_key(), files);
	if (!words.isEmpty())
		m_captions.insert(caption_place(to, files[0]), qMakePair(words, m_text->text().trimmed()));
	if (working() || !m_to_send.isEmpty() || !m_waiting.isEmpty())
		for (const QString &f : files)
			(void)send_after(to, f);
	else
		(void)begin_files(to, files);
	return true;
}

/* NOT SENT, AND ITS WORDS NOT LOST WITH IT: both where they were before Send, where nothing
 * has been begun there since. False for a file without words, or with a time of its own, which
 * is offered again as it is. */
bool fzn_conversation_view::put_back(const QString &conversation, const QString &path, const QString &why)
{
	const QString place = caption_place(conversation, path);

	if (!m_captions.contains(place) || m_due.value(path) || conversation != m_contact
	    || m_meant.value(path).second != typing_key() || !m_text->text().isEmpty() || !staged().isEmpty()
	    || !m_edit_of.isEmpty() || !m_later_id.isEmpty() || !m_words_pack.isEmpty() || !QFileInfo::exists(path))
		return false;
	set_staged(open_who(), { path });
	m_text->setText(m_captions.take(place).second);
	m_drafts->edited();
	show_staged();
	m_notice->say(tr("%1 It is here again with what you wrote: send it, or remove it.").arg(why));
	return true;
}

/* THE WORDS, in as many lines as they take (sec 1775), the first of them the
 * reply. What did not go stays in the box, and only that. */
bool fzn_conversation_view::send_words(const QString &words, bool from_box)
{
	const QByteArray text = words.toUtf8();

	/* A LINE OF ONE'S OWN CHANGED, sec 1783: the words as one edit of it. */
	if (from_box && m_edit_of.size() == (int)FZN_MESSAGE_ID_LEN) {
		char wrapped[FZN_MESSAGE_TEXT_MAX + 1u];
		QByteArray kept;

		/* A FILE'S WORDS, sec 2290, which alone go: who reads it keeps the file. None left,
		 * and its bare reference says so. */
		if (m_change_file.isEmpty())
			kept = marked(text.trimmed(), (int)(FZN_MESSAGE_TEXT_MAX - FZN_MESSAGE_EDIT_HEAD_LEN));
		else if (!words_for_file(&kept))
			return false;
		else if (kept.isEmpty())
			kept = m_change_file;
		const size_t n = kept.isEmpty() ? 0u
		                                : fzn_message_edit_write((const uint8_t *)m_edit_of.constData(), kept.constData(),
		                                                         (size_t)kept.size(), wrapped, sizeof wrapped);
		if (!n) {
			m_notice->say(text.trimmed().isEmpty() ? tr("A line cannot be changed to nothing: Unsend takes it back.")
			                             : tr("That is too long to change a line to."));
			return false;
		}
		if (!send_line(QByteArray(wrapped, (int)n)))
			return false;
		m_edit_of.clear();
		reply_to(QByteArray());
		return true;
	}
	const bool reply = m_reply_to.size() == (int)FZN_MESSAGE_ID_LEN;
	const int most = (int)FZN_MESSAGE_TEXT_MAX, first = most - (reply ? (int)FZN_MESSAGE_REPLY_HEAD_LEN : 0);
	QList<QByteArray> pieces = fzn_line_pieces(text, first);

	/* WHOM EACH NAMES goes with it, sec 2156, and takes of its room: shorter
	 * lines until every one has both. At the shortest one goes with its words
	 * alone, which is a person naming a dozen in a breath. */
	for (int less = 0; less <= most - FZN_LINE_PIECE_LEAST; less += (int)FZN_MESSAGE_NAMES_TAIL_LEN(1u)) {
		const QList<QByteArray> cut = fzn_line_pieces(text, qMax(FZN_LINE_PIECE_LEAST, first - less), most - less);
		bool fits = true;

		for (int i = 0; fits && i < cut.size(); i++)
			fits = !marked(cut[i], i ? most : first).isEmpty();
		if (!fits)
			continue;
		pieces = cut;
		break;
	}

	if (pieces.size() > FZN_LINE_PIECES_MAX) {
		m_notice->say(tr("That is too long for a message: send it as a file."));
		return false;
	}
	/* NOTHING WRITTEN is refused as it was, by what sends it. */
	if (pieces.isEmpty())
		return send_as_reply(text);
	bool first_piece = true;
	while (!pieces.isEmpty()) {
		const QByteArray named = marked(pieces.first(), reply && first_piece ? first : most);
		if (!send_as_reply(named.isEmpty() ? pieces.first() : named)) {
			if (from_box) {
				m_text->setText(QString::fromUtf8(pieces.join("\n")));
				m_drafts->edited();
			}
			return false;
		}
		pieces.removeFirst();
		first_piece = false;
		/* ONE AFTER ANOTHER in the conversation too: it orders lines by the
		 * millisecond they were written. */
		if (!pieces.isEmpty())
			QThread::msleep(2);
	}
	return true;
}

/* IN REPLY, sec 1282: the words after the line they answer's id -- a
 * sticker's reference and a suggestion's too (sec 1527), which went out
 * plain and left the reply pending (fuzzypickles' 0950Z item 8). */
bool fzn_conversation_view::send_as_reply(const QByteArray &text)
{
	QByteArray out = text;

	if (m_reply_to.size() == (int)FZN_MESSAGE_ID_LEN && !text.trimmed().isEmpty()) {
		char wrapped[FZN_MESSAGE_TEXT_MAX + 1u];
		const size_t n = fzn_message_reply_write((const uint8_t *)m_reply_to.constData(), text.constData(),
		                                 (size_t)text.size(), wrapped, sizeof wrapped);
		if (!n) {
			m_notice->say(tr("That is too long to send as a reply."));
			return false;
		}
		out = QByteArray(wrapped, (int)n);
	}
	/* AT THE TIME CHOSEN, sec 2186, each of several a millisecond after the one before it, so
	 * they go in the order written; the first is the waiting line being changed. */
	fzn_rpc_send_later(&m_rpc->c, (uint64_t)m_later_at);
	m_send_as = m_later_id;
	const bool sent = send_line(out);
	fzn_rpc_send_later(&m_rpc->c, 0);
	m_send_as.clear();
	if (!sent)
		return false;
	m_later_id.clear();
	if (m_later_at)
		m_later_at++;
	reply_to(QByteArray());
	return true;
}

void fzn_conversation_view::ask_when(QWidget *by)
{
	const QByteArray in = open_who();

	if (!m_can_later || m_contact.isEmpty())
		return;
	if (!m_edit_of.isEmpty()) {
		m_notice->say(tr("A change of a line already sent goes at once."));
		return;
	}
	m_later_when->set_now_ms((qint64)m_now * 1000);
	m_later_when->ask(by, by->mapToGlobal(QPoint(0, by->height())), m_later_at, [this, in](qint64 at) {
		if (in == open_who())
			send_at(at);
	});
}

void fzn_conversation_view::send_at(qint64 at_ms)
{
	if (!at_ms) {
		later_let_go(true);
		return;
	}
	if (!m_can_later || !m_edit_of.isEmpty())
		return;
	m_later_at = at_ms;
	m_later_said->setText((m_later_id.isEmpty() ? tr("What you send next goes %1.") : tr("Changing the line that goes %1."))
	                              .arg(fzn_due_words(at_ms, m_later->now_ms())));
	m_later_row->show();
	qtkit_announce(m_later_row, m_later_said->text());
	fzn_type_here(m_text);
}

/* WHAT WAS SENT WAITS, said; what is sent next goes at once again. */
void fzn_conversation_view::later_done()
{
	if (m_later_at)
		m_notice->say_briefly(tr("It goes %1.").arg(fzn_due_words(m_later_at, m_later->now_ms())));
	later_let_go(false);
}

/* NO TIME CHOSEN ANY MORE; `words` where those of a waiting line go from the box with it. */
void fzn_conversation_view::later_let_go(bool words)
{
	const bool changing = !m_later_id.isEmpty();

	m_later_at = 0;
	m_later_id.clear();
	m_later_when->close_it();
	m_later_row->hide();
	if (words && changing) {
		end_change();
		reply_to(QByteArray());
	}
}

/* `words` OF A LINE OF ONE'S OWN in the box, to change; `file` the reference they go with. */
void fzn_conversation_view::begin_change(const QString &words, const QByteArray &file)
{
	if (!m_changing)
		m_drafts->set_aside();
	m_changing = true;
	m_change_file = file;
	m_text->setText(words);
	show_staged();
}

void fzn_conversation_view::end_change(const QString &keep)
{
	if (!m_changing)
		return;
	m_changing = false;
	m_change_file.clear();
	m_text->setText(both_drafts(m_drafts->take_back(), keep));
	if (!keep.isEmpty())
		m_drafts->edited();
}

/* A WAITING LINE'S WORDS IN THE BOX, to go at the time it has and in answer to what it did. */
void fzn_conversation_view::change_later(const fzn_later_row &row)
{
	uint8_t answered[FZN_MESSAGE_ID_LEN];
	size_t at = 0;

	if (!m_words_pack.isEmpty())
		end_sticker_words();
	/* ANOTHER BEING CHANGED gives way, and what was typed comes back before it is put aside. */
	later_let_go(true);
	reply_to(QByteArray());
	if (fzn_message_reply_parse(row.text.constData(), (size_t)row.text.size(), answered, &at))
		reply_to(QByteArray((const char *)answered, (int)sizeof answered));
	m_later_id = row.id;
	begin_change(QString::fromUtf8(row.typed()), row.file());
	send_at(row.due);
}

QString fzn_conversation_view::later_bar() const { return m_later_row->isHidden() ? QString() : m_later_said->text(); }

/* WHAT WAITS HERE, AND WHAT WENT LATE, read again; and "Later" offered where the node knows
 * of it, the row laid out for one more button or without. */
void fzn_conversation_view::read_later()
{
	const QByteArray key = typing_key();
	const bool could = m_can_later;

	m_later->set_now_ms((qint64)m_now * 1000);
	m_later->set_hidden_file_words(m_hidden_file_words);
	const bool read = key.size() == (int)FZN_PUBKEY_LEN && m_later->read(key);
	m_can_later = read || (could && !m_rpc->c.answered);
	/* ITS TIME CAME WHILE IT WAS BEING CHANGED, or another device ended it: what it was to
	 * say is this person's still, and may be sent as a line of its own. */
	m_later_went = read && !m_later_id.isEmpty() && !m_later->waits_for(m_later_id);
	if (m_can_later != could)
		apply_touch();
}

void fzn_conversation_view::change_too_late()
{
	const QString words = m_text->text();

	if (!m_later_went || m_later_id.isEmpty())
		return;
	m_later_went = false;
	m_later_id.clear();
	later_let_go(false);
	reply_to(QByteArray());
	end_change(words);
	m_notice->say(tr("The line you were changing waits no more: it was sent as it was, or deleted. What you wrote is kept "
	                 "here, as a line of its own."));
}

void fzn_conversation_view::show_stickers(bool on)
{
	/* THE FOCUS TO THE LINE BEING WRITTEN, AND THE END KEPT (sec 2015): the
	 * picker hidden with the focus in it gave the focus to the next in line,
	 * the lines, which chose their first row and scrolled to it -- the
	 * sticker just sent out of sight at the bottom. */
	const bool at_end = m_follow;
	if (!on && m_picker->isVisible()) {
		QWidget *focus = QApplication::focusWidget();
		if (focus && (focus == m_picker || m_picker->isAncestorOf(focus)))
			m_text->setFocus(Qt::OtherFocusReason); /* keyboard-not: put away, not to type */
	}
	if (on)
		(void)m_picker->refresh();
	m_picker->setVisible(on);
	if (!on && at_end)
		m_lines->scrollToBottom();
	if (m_stickers->isChecked() != on)
		m_stickers->setChecked(on);
}

bool fzn_conversation_view::stickers_shown() const { return !m_picker->isHidden(); }

#define ROLE_SUGGEST_PACK (Qt::UserRole + 40)
#define ROLE_SUGGEST_ID (Qt::UserRole + 41)
#define SUGGEST_SHOWN 8

void fzn_conversation_view::suggest_now()
{
	/* EACH STICKER DRAWN ONCE, by its pack and id, for the view's life:
	 * the row is asked again at every pause in the typing. */
	static QHash<QString, QPixmap> drawn_once;
	auto *found = new fzn_rpc_sticker_match_resp_t;
	const QByteArray typed = m_text->text().toUtf8();
	QByteArray answered;

	/* A REPLY'S LINE IS ITS CONTEXT, sec 1321: stickers that fit the line
	 * answered are offered before a word is typed. */
	for (int i = 0; !m_reply_to.isEmpty() && i < m_lines->count() && answered.isEmpty(); i++)
		if (m_lines->item(i)->data(ROLE_ID).toByteArray() == m_reply_to)
			answered = m_lines->item(i)->data(ROLE_BODY).toString().toUtf8();
	m_suggest->clear();
	if (m_contact.isEmpty() || (typed.trimmed().isEmpty() && answered.trimmed().isEmpty())
	    || (answered.isEmpty() ? fzn_rpc_sticker_match(&m_rpc->c, typed.constData(), (size_t)typed.size(), found)
	                           : fzn_rpc_sticker_answer(&m_rpc->c, answered.constData(), (size_t)answered.size(),
	                                                    typed.constData(), (size_t)typed.size(), found))
	               != FZN_RPC_OK) {
		m_suggest->hide();
		delete found;
		return;
	}
	for (size_t i = 0; i < found->count && i < SUGGEST_SHOWN; i++) {
		const fzn_rpc_sticker_match_entry_t *e = &found->entries[i];
		char hex[65];
		fzn_hex_encode(e->root, 32, hex);
		const QByteArray pack(hex, 64);
		const QString key = QString::fromLatin1(pack) + QLatin1Char('/') + QString::number(e->id);
		const QString words = QString::fromUtf8(e->description, (int)e->description_len);
		auto *item = new QListWidgetItem(m_suggest);

		if (!drawn_once.contains(key)) {
			uint8_t *art = nullptr;
			size_t art_len = 0;
			uint8_t format = 0;
			QPixmap pic;
			if (fzn_rpc_sticker_art(&m_rpc->c, pack.constData(), 64, e->id, FZN_STICKER_THUMB, ART_MAX, &art,
			                        &art_len, &format)
			    == FZN_RPC_OK)
				pic = fzn_sticker_render_art(art, art_len, format, QSize(56, 56)).pixmap;
			free(art);
			drawn_once.insert(key, pic);
		}
		const QPixmap pic = drawn_once.value(key);
		if (!pic.isNull())
			item->setIcon(QIcon(pic));
		else
			item->setText(words.isEmpty() ? tr("a sticker") : words);
		item->setToolTip(fzn_plain_tip(words));
		item->setData(Qt::AccessibleTextRole, words.isEmpty() ? tr("a sticker") : words);
		item->setData(ROLE_SUGGEST_PACK, pack);
		item->setData(ROLE_SUGGEST_ID, (qulonglong)e->id);
	}
	m_suggest->setVisible(m_suggest->count() > 0 && !m_low);
	delete found;
}

QStringList fzn_conversation_view::suggested() const
{
	QStringList out;
	for (int i = 0; i < m_suggest->count(); i++)
		out << m_suggest->item(i)->data(Qt::AccessibleTextRole).toString();
	return out;
}

/* ONE CHOSEN SENT, IN PLACE OF THE WORDS, as LINE does: the line cleared
 * once the sticker went, and kept if it did not. */
bool fzn_conversation_view::send_suggested(int i)
{
	QListWidgetItem *item = i >= 0 ? m_suggest->item(i) : nullptr;
	char ref[FZN_STICKER_REF_SENT_MAX + 1];
	size_t ref_len = 0;

	if (!item)
		return false;
	if (!same_person())
		return false;
	const QByteArray pack = item->data(ROLE_SUGGEST_PACK).toByteArray();
	if (fzn_rpc_sticker_reference(&m_rpc->c, pack.constData(), (size_t)pack.size(),
	                              (uint64_t)item->data(ROLE_SUGGEST_ID).toULongLong(), ref, sizeof ref, &ref_len)
	    != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	/* A REFUSED SEND SAYS SO ITSELF, and the words stay. */
	if (!send_as_reply(QByteArray(ref, (int)ref_len)))
		return false;
	m_text->clear();
	m_drafts->keep();
	m_suggest->clear();
	m_suggest->hide();
	later_done();
	refresh();
	return true;
}

bool fzn_conversation_view::send_sticker(const QString &ref)
{
	if (!same_person())
		return false;
	if (!send_as_reply(ref.toUtf8()))
		return false;
	show_stickers(false);
	later_done();
	refresh();
	return true;
}

/* ONE LINE SENT to the conversation open: 1, or the refusal said. */
bool fzn_conversation_view::send_line(const QByteArray &text) { return send_line_to(m_contact, text); }

/* THE NAME STILL WHOSE IT WAS WHEN THE CONVERSATION WAS OPENED, sec 2162: a line
 * and a file go to a name, so what was meant for one would reach whoever has
 * been given it since. Asked before anything of an act is done, since the box and
 * the reply are another conversation's after it; 0 where it is another's, said, with
 * their conversation shown. A node that does not say refuses for itself. */
bool fzn_conversation_view::same_person()
{
	if (m_typing_for != m_contact || m_typing_key.size() != 32)
		return true;
	const QByteArray now = key_named(m_contact);

	if (now.size() != 32 || now == m_typing_key)
		return true;
	const QString who = fzn_conversation_name(m_contact);

	/* WORDS BEING WRITTEN AS A CHANGE of a line of theirs are kept as what is
	 * typed to them: an edit ends with its conversation, and took them. */
	{
		const QString words = m_later_id.isEmpty() ? changed_words() : m_text->text();

		if (!words.isEmpty())
			m_edit_of.clear();
		m_later_id.clear();
		if (!words.isEmpty())
			end_change(words);
	}
	(void)open(m_contact);
	m_notice->say(tr("%1 is somebody else now. Nothing was sent, and what you wrote is kept for whom you wrote it to.").arg(fzn_own_way(who)), true);
	return false;
}

/* THE OPEN CONVERSATION AS THE NODE TAKES IT, by its key: an act on a line of it is of
 * them, whoever has the name by now. */
QByteArray fzn_conversation_view::open_who()
{
	return fzn_gui_who(typing_key(), m_typing_group, m_contact);
}

/* WHAT A LINE OF ONE'S OWN IS BEING CHANGED TO, where it is to be anything else. */
QString fzn_conversation_view::changed_words() const
{
	const QString words = m_edit_of.isEmpty() ? QString() : m_text->text();

	return words.trimmed().isEmpty() || words == m_edit_was ? QString() : words;
}

bool fzn_conversation_view::send_line_to(const QString &conversation, const QByteArray &text, const QByteArray &key)
{
	const QByteArray who = fzn_gui_who(key, conversation.startsWith(QLatin1Char('@')), conversation);

	if (conversation.isEmpty() || text.trimmed().isEmpty())
		return false;
	const bool group = conversation.startsWith(QLatin1Char('@'));
	/* THE SAME LINE AGAIN after no answer goes under the id it went under,
	 * sec 2027: the node may have filed it, and files it once. */
	const uint8_t *id = m_send_as.size() == (int)FZN_MESSAGE_ID_LEN ? (const uint8_t *)m_send_as.constData()
	                                                                : m_unanswered.id_for(&m_rpc->c, who + '\n' + text);
	if (!id) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	const int rc = group ? fzn_rpc_group_send_as(&m_rpc->c, who.constData() + 1, (size_t)who.size() - 1,
	                                             text.constData(), (size_t)text.size(), id)
	                     : fzn_rpc_message_send_as(&m_rpc->c, who.constData(), (size_t)who.size(),
	                                               text.constData(), (size_t)text.size(), id);
	if (rc == FZN_RPC_ERR_TIMEOUT) {
		/* NOT ANSWERED YET: the words kept, and the id with them. */
		m_notice->say(tr("Not answered yet -- the line may have gone. Send it again to be sure: it goes once."));
		return false;
	}
	m_unanswered.after(rc);
	if (rc != FZN_RPC_OK) {
		/* THE LINE KEPT, so nothing typed is lost to a refusal. */
		m_notice->say(fzn_gui_by_name(failed_words(m_rpc), key, fzn_conversation_name(conversation)));
		return false;
	}
	return true;
}

/* A ROW'S WORDS WHERE THEIR START ALONE IS SHOWN, sec 2290: a file sent with words by what
 * it is and them. Any other as the row has it. */
QString fzn_conversation_view::brief_of(const QListWidgetItem *item) const
{
	const QByteArray raw = item->data(ROLE_RAW).toByteArray();
	const QString body = item->data(ROLE_BODY).toString();

	if (fzn_file_words(raw).isEmpty())
		return body;
	const QString said = fzn_line_brief(raw.constData(), (size_t)raw.size(), m_hidden_file_words);
	/* WHO WROTE IT in a group is a first line of its own. */
	return m_contact.startsWith(QLatin1Char('@')) && item->data(ROLE_IN).toBool()
	               ? body.section(QLatin1Char('\n'), 0, 0) + QLatin1Char('\n') + said
	               : said;
}

void fzn_conversation_view::reply_to(const QByteArray &id)
{
	QString quoted, who;

	/* A REPLY, OR ITS CANCEL, ENDS AN EDIT, and the words it put in the box. */
	if (!m_edit_of.isEmpty()) {
		m_edit_of.clear();
		m_text->clear();
		end_change();
	}
	m_reply_to = id.size() == (int)FZN_MESSAGE_ID_LEN ? id : QByteArray();
	for (int i = 0; !m_reply_to.isEmpty() && i < m_lines->count() && quoted.isEmpty(); i++)
		if (m_lines->item(i)->data(ROLE_ID).toByteArray() == m_reply_to) {
			const QListWidgetItem *answered = m_lines->item(i);
			quoted = brief_of(answered);
			/* WHO WROTE IT: a group's line carries its writer on its first
			 * line; a contact's is theirs; this user's own, yourself. */
			if (!answered->data(ROLE_IN).toBool())
				who = tr("yourself");
			else if (m_contact.startsWith(QLatin1Char('@')) && quoted.contains(QLatin1Char('\n'))) {
				who = quoted.section(QLatin1Char('\n'), 0, 0);
				quoted = quoted.section(QLatin1Char('\n'), 1);
			} else
				who = m_contact;
		}
	quoted = quoted.simplified();
	if (quoted.size() > 40)
		quoted = quoted.left(39) + QChar(0x2026);
	m_text->setPlaceholderText(m_reply_to.isEmpty() ? tr("Write a line")
	                                                : tr("Your reply to \"%1\"").arg(fzn_own_way(quoted)));
	if (m_reply_row) {
		m_reply_said->setText(m_reply_to.isEmpty() ? QString() : tr("Replying to %1: %2").arg(fzn_own_way(who), fzn_own_way(quoted)));
		m_reply_row->setVisible(!m_reply_to.isEmpty());
	}
	if (!m_reply_to.isEmpty())
		fzn_type_here(m_text);
	suggest_now();
	show_staged();
}

QByteArray fzn_conversation_view::replying() const { return m_reply_to; }

/* A LINE OF ONE'S OWN, SAID AGAIN, sec 1783: its words put in the box to
 * change, the reply bar saying so, the next send the edit. */
bool fzn_conversation_view::edit_line(const QByteArray &id)
{
	for (int i = 0; i < m_lines->count(); i++) {
		const QListWidgetItem *item = m_lines->item(i);

		if (item->data(ROLE_ID).toByteArray() != id || !may_edit(item))
			continue;
		const QByteArray raw = item->data(ROLE_RAW).toByteArray();
		const size_t caption = fzn_message_caption_at(raw.constData(), (size_t)raw.size());
		const QString words = said_with(raw);
		const QByteArray file = caption ? raw.left((int)caption - (caption < (size_t)raw.size())) : QByteArray();
		QString quoted = (caption ? fzn_line_brief(raw.constData(), (size_t)raw.size(), m_hidden_file_words) : words).simplified();

		if (!m_words_pack.isEmpty())
			end_sticker_words();
		/* A CHANGE GOES AT ONCE: no time chosen before is for it. */
		later_let_go(true);
		reply_to(QByteArray());
		m_edit_of = id;
		m_edit_was = words;
		if (quoted.size() > 40)
			quoted = quoted.left(39) + QChar(0x2026);
		begin_change(words, file);
		m_text->setPlaceholderText(tr("Your line, changed"));
		if (m_reply_row) {
			m_reply_said->setText(tr("Changing your line: %1").arg(fzn_own_way(quoted)));
			m_reply_row->setVisible(true);
		}
		fzn_type_here(m_text);
		return true;
	}
	return false;
}

QByteArray fzn_conversation_view::editing() const { return m_edit_of; }

/* THIS USER'S OWN PLAIN LINE, NOT TAKEN BACK, WITHIN A DAY OF SENDING IT. */
bool fzn_conversation_view::may_edit(const QListWidgetItem *item) const
{
	const qulonglong now = m_now ? m_now : (qulonglong)time(NULL);

	if (!item || item->data(ROLE_ID).toByteArray().size() != (int)FZN_MESSAGE_ID_LEN || item->data(ROLE_IN).toBool()
	    || item->data(ROLE_UNSENT).toBool() || item->data(ROLE_TAKEN_OUT).toBool() || item->data(ROLE_POLL).toBool()
	    || item->data(ROLE_PERSON).toBool()
	    /* A FILE'S WORDS MAY BE, sec 2290; a voice message's place has none to write. */
	    || fzn_voice_named(QString::fromUtf8(item->data(ROLE_FILE).toByteArray().mid(72))) >= 0
	    || !item->data(ROLE_STICKER).toByteArray().isEmpty() || item->data(ROLE_RAW).toByteArray().isEmpty())
		return false;
	const qulonglong sent = item->data(ROLE_AT).toULongLong();
	return sent && now >= sent && now - sent < FZN_MESSAGE_EDIT_WINDOW_MS / 1000u;
}

QString fzn_conversation_view::reply_bar() const
{
	return m_reply_row && !m_reply_row->isHidden() ? m_reply_said->text() : QString();
}

bool fzn_conversation_view::unsend(const QByteArray &id)
{
	const QByteArray who = open_who();

	if (id.size() != (int)FZN_MESSAGE_ID_LEN || m_contact.isEmpty())
		return false;
	if (fzn_rpc_message_unsend(&m_rpc->c, who.constData(), (size_t)who.size(), (const uint8_t *)id.constData())
	    != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	m_notice->say(tr("Taken back."));
	refresh();
	return true;
}

/* WHICH OF ITS LINES THIS USER KEEPS, sec 2185. A node of before that knows of none marks
 * none, and its refusal is nobody's news. */
void fzn_conversation_view::read_kept()
{
	const QByteArray key = typing_key();
	fzn_rpc_kept_id_t *rows = nullptr;
	size_t count = 0;

	m_lines_kept.clear();
	m_can_keep = key.size() == (int)FZN_PUBKEY_LEN
	             && fzn_rpc_kept_in(&m_rpc->c, (const uint8_t *)key.constData(), &rows, &count) == FZN_RPC_OK;
	for (size_t i = 0; i < count; i++)
		m_lines_kept.insert(QByteArray((const char *)rows[i].id, (int)sizeof rows[i].id));
	free(rows);
}

/* WHICH VOICE MESSAGES OF THE LINES HELD, from `from` on, WERE HEARD, sec 2360, on this device or another of this
 * user's: asked of those not known to be, as one that was stays so. A node of before keeps none,
 * and then nothing is said of any. */
void fzn_conversation_view::read_heard(int from)
{
	const QByteArray key = typing_key();
	QByteArray ids;

	if (key.size() != (int)FZN_PUBKEY_LEN)
		return;
	for (int i = from; i < m_held->lines.size(); i++) {
		const fzn_rpc_inbox_entry_t *l = &m_held->lines[i].line;

		if (voice_came(l) && !m_lines_heard.contains(id_of(l)))
			ids += id_of(l);
	}
	if (ids.isEmpty())
		return;
	const int n = ids.size() / (int)FZN_MESSAGE_ID_LEN;
	QByteArray heard(n, '\0');
	m_says_heard = fzn_rpc_heard_in(&m_rpc->c, (const uint8_t *)key.constData(),
	                                reinterpret_cast<const uint8_t(*)[FZN_MESSAGE_ID_LEN]>(ids.constData()), (size_t)n,
	                                reinterpret_cast<uint8_t *>(heard.data()))
	               == FZN_RPC_OK;
	for (int i = 0; m_says_heard && i < n; i++)
		if (heard.at(i))
			m_lines_heard.insert(ids.mid(i * (int)FZN_MESSAGE_ID_LEN, (int)FZN_MESSAGE_ID_LEN));
}

/* ENOUGH OF IT HEARD, or all there is. */
void fzn_conversation_view::heard_so_far()
{
	if (m_voice->playing() && m_voice->position_ms() >= HEARD_MS)
		say_heard();
}

/* THE ONE THAT PLAYS WAS LISTENED TO: said to the node, which says it to this user's other devices
 * and to nobody else. Once for each playing of it, so that a host that does not answer is not
 * asked at every tick; it is said again as it is played again. */
void fzn_conversation_view::say_heard()
{
	const int row = voice_row();
	const QByteArray line = m_playing_line, who = open_who();

	if (row < 0 || line == m_heard_told || line.size() != (int)FZN_MESSAGE_ID_LEN || !m_lines->item(row)->data(ROLE_IN).toBool()
	    || m_lines_heard.contains(line))
		return;
	m_heard_told = line;
	if (fzn_rpc_message_heard(&m_rpc->c, who.constData(), (size_t)who.size(), (const uint8_t *)line.constData()) != FZN_RPC_OK)
		return;
	m_lines_heard.insert(line);
	if (m_lines->item(row)->data(ROLE_UNHEARD).toBool())
		refresh();
}

bool fzn_conversation_view::keep(const QByteArray &id, bool came, bool on)
{
	const QByteArray who = open_who();

	if (id.size() != (int)FZN_MESSAGE_ID_LEN || m_contact.isEmpty())
		return false;
	if (fzn_rpc_message_keep(&m_rpc->c, who.constData(), (size_t)who.size(), came ? 0 : 1, (const uint8_t *)id.constData(),
	                         on ? 1 : 0)
	    != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	refresh();
	m_notice->say_briefly(on ? tr("Kept, for you alone. It stays when the chat is cleared.") : tr("Kept no more."));
	return true;
}

bool fzn_conversation_view::delete_for_me(const QByteArray &id, bool came)
{
	const QByteArray who = open_who();

	if (id.size() != (int)FZN_MESSAGE_ID_LEN || m_contact.isEmpty())
		return false;
	if (fzn_rpc_message_let_go(&m_rpc->c, who.constData(), (size_t)who.size(), came ? 0 : 1,
	                           (const uint8_t *)id.constData())
	    != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	m_held->let_go.insert(id);
	refresh();
	m_notice->say_briefly(tr("Deleted for you. Your other devices follow as they are heard from."));
	return true;
}

bool fzn_conversation_view::fade(uint32_t seconds)
{
	const QByteArray who = open_who();

	if (m_contact.isEmpty())
		return false;
	if (fzn_rpc_fade_set(&m_rpc->c, who.constData(), (size_t)who.size(), seconds) != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	refresh();
	m_notice->say(seconds ? tr("Lines written from now on go from your devices after %1.").arg(fzn_span_words(seconds))
	                      : tr("Lines written from now on stay on your devices."));
	return true;
}

bool fzn_conversation_view::disown(const QByteArray &id)
{
	const QByteArray who = open_who();

	if (id.size() != (int)FZN_MESSAGE_ID_LEN || m_contact.isEmpty())
		return false;
	if (fzn_rpc_message_disown(&m_rpc->c, who.constData(), (size_t)who.size(), (const uint8_t *)id.constData())
	    != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	/* WHAT HAPPENS NEXT, said: their devices are asked when next they talk with this one. */
	m_notice->say(m_contact.startsWith(QLatin1Char('@'))
	                      ? tr("Asked: the members who are your contacts will see it marked as not from you, as each of "
	                           "their devices next talks with yours.")
	                      : tr("Asked: %1 will see it marked as not from you, as their device next talks with yours.")
	                                .arg(fzn_conversation_name(m_contact)));
	return true;
}

QStringList fzn_conversation_view::reactions()
{
	return { QString::fromUtf8("\xf0\x9f\x91\x8d"), QString::fromUtf8("\xe2\x9d\xa4\xef\xb8\x8f"),
	         QString::fromUtf8("\xf0\x9f\x98\x82"), QString::fromUtf8("\xf0\x9f\x98\xae"),
	         QString::fromUtf8("\xf0\x9f\x98\xa2"), QString::fromUtf8("\xf0\x9f\x99\x8f") };
}

bool fzn_conversation_view::react(const QByteArray &id, const QString &reaction)
{
	const QByteArray r = reaction.toUtf8();
	char text[FZN_MESSAGE_TEXT_MAX + 1u];
	size_t n;

	if (id.size() != (int)FZN_MESSAGE_ID_LEN
	    || !(n = fzn_message_reaction_write((const uint8_t *)id.constData(), r.constData(), (size_t)r.size(),
	                                        text, sizeof text)))
		return false;
	if (!same_person())
		return false;
	if (!send_line(QByteArray(text, (int)n)))
		return false;
	refresh();
	return true;
}

void fzn_conversation_view::select_line(int row)
{
	QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;
	if (item && m_lines->currentRow() != row)
		m_lines->setCurrentRow(row);
	/* A REFRESH PUTS THE CHOICE BACK ITSELF, and the same line chosen again
	 * offers nothing new: its notice stands, an act's answer included. */
	const QString key = choice_key(item);
	if (m_refreshing)
		return;
	if (key == m_chosen) {
		play_on(item);
		return;
	}
	play(item);
	m_chosen = key;
	/* A NEW CHOICE ONLY: its sound once, not again at a refresh; and a
	 * pop-up sticker across the log (sec 1302). */
	if (item)
		sound(item);
	pop(item);
	m_react->setEnabled(item && item->data(ROLE_ID).toByteArray().size() == (int)FZN_MESSAGE_ID_LEN);
	offer_for(item);
}

/* WHAT THE CHOSEN LINE OFFERS, sec 1253: a file, saved if it is here whole
 * and got if not; a sticker that came in, its pack kept. Any other line
 * takes back an offer standing, and leaves a said answer be. */
void fzn_conversation_view::offer_for(QListWidgetItem *item)
{
	/* THE NOTICE IS LONG WORK'S while it runs (sec 1710): how far it has
	 * got and its Stop, not taken by a line chosen or refreshed meanwhile;
	 * a line's offer is made when one is chosen after it ends, what the
	 * work came to being said until then. */
	if (m_work->running() || m_sending->running())
		return;
	if (item && item->data(ROLE_BLOCKED).toBool()) {
		const QByteArray of = item->data(ROLE_ID).toByteArray();

		m_notice->offer(tr("Somebody you blocked wrote this."), tr("Show the line"), [this, of]() { (void)show_blocked(of); });
		return;
	}
	const QByteArray ref = item ? item->data(ROLE_FILE).toByteArray() : QByteArray();
	const QByteArray sticker = item ? item->data(ROLE_STICKER).toByteArray() : QByteArray();

	/* THE OTHER SIDE SAYS HOW LONG LINES STAY, sec 2160: the same offered here, and
	 * what it is worth said first. Nothing of this user's goes by another's word. */
	if (item && item->data(ROLE_FADE).isValid()) {
		const uint32_t seconds = item->data(ROLE_FADE).toUInt() - 1u;
		const QByteArray who = open_who();
		uint32_t mine = 0, theirs = 0;
		uint64_t theirs_at = 0;
		const auto same = [this, seconds, who]() {
			if (who == open_who())
				(void)fade(seconds);
		};

		if (fzn_rpc_fade_get(&m_rpc->c, who.constData(), (size_t)who.size(), &mine, &theirs, &theirs_at) != FZN_RPC_OK) {
			m_notice->say(failed_words(m_rpc));
			return;
		}
		if (mine == seconds)
			m_notice->say(seconds ? tr("Lines here go from your devices after %1 too.").arg(fzn_span_words(seconds))
			                      : tr("Lines here stay on your devices too."));
		else
			m_notice->offer(seconds ? tr("This is a promise by the sender's program: a screenshot, a backup or another "
			                              "program can keep a line. Your devices keep theirs unless you do the same.")
			                        : tr("Your devices still let lines here go after %1.").arg(fzn_span_words(mine)),
			                tr("Do the same"), same);
		return;
	}
	if (!ref.isEmpty()) {
		fzn_rpc_blob_status_resp_t st;
		const QString name = QString::fromUtf8(ref.mid(72));

		memset(&st, 0, sizeof st);
		const int row = m_lines->row(item);
		/* WHAT A TAP ON IT WANTS (fuzzypickles' Android walk, item 6): a
		 * picture shown, a voice message played -- Save the file, offered
		 * alone, left them to the menu a hold opens. Save stays there. */
		/* WHAT IT CAME TO AS A PICTURE (sec 1999) after it: too large to
		 * show here offers Save, not a picture nobody can see. */
		const QString said = item->data(ROLE_PICTURE_SAID).toString();
		const QString here = said.isEmpty() ? tr("%1, %2, is here.").arg(fzn_own_way(name), fzn_size_words(file_size(ref)))
		                                    : tr("%1, %2, is here. %3").arg(fzn_own_way(name), fzn_size_words(file_size(ref)), said);
		if (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) == FZN_RPC_OK && st.known
		    && st.complete && pictured(row))
			m_notice->offer(here, tr("Show the picture"), [this]() { (void)show_picture(m_lines->currentRow()); });
		/* THE ONE THAT PLAYS has its own strip. */
		else if (voice_on(row))
			m_notice->clear();
		else if (st.known && st.complete && (voice_here(row) || playable(row)))
			m_notice->offer(here, tr("Play"), [this]() { (void)play_chosen(); });
		else if (st.known && st.complete)
			m_notice->offer(here, tr("Save the file"), [this]() { (void)save_to(QString()); });
		/* ON ITS WAY (sec 1998): how much is here, not "Get the file" as
		 * though nothing were under way -- asked again only where it stands
		 * still. */
		else if (const int waits = st.known && !st.why[0] ? fzn_metered_file_waits(&m_rpc->c, ref.left(32)) : 0)
			m_notice->offer(waits == 1 ? tr("%1, %2, waits for Wi-Fi.").arg(fzn_own_way(name), fzn_size_words(file_size(ref)))
			                           : tr("%1, %2, waits until your device that has it is on Wi-Fi.")
			                                     .arg(fzn_own_way(name), fzn_size_words(file_size(ref))),
			                tr("Get it now"), [this]() { (void)fetch(); });
		else if (st.known) {
			QString where;
			bool stuck = false;
			for (const pending_save &p : m_pending)
				if (p.ref == ref && !p.how)
					where = p.where;
			const QString text = arriving_words(ref, st, where, &stuck);
			if (stuck)
				m_notice->offer(text, tr("Ask again"), [this]() { (void)fetch(); });
			else
				m_notice->offer(text, QString(), nullptr);
			follow(ref, where, text);
		} else
			m_notice->offer(tr("%1, said to be %2.").arg(fzn_own_way(name), fzn_size_words(file_size(ref))), tr("Get the file"),
			                [this]() { (void)fetch(); });
		return;
	}
	if (sticker.size() > 145 && item->data(ROLE_IN).toBool()) {
		m_notice->offer(tr("A sticker from a pack you can keep."), tr("Keep this sticker pack"),
		                [this]() { (void)keep_pack(); });
		return;
	}
	/* ANY OTHER LINE CAN BE ANSWERED, sec 1282; a past call cannot. */
	const QByteArray id = item ? item->data(ROLE_ID).toByteArray() : QByteArray();
	/* A POLL IS FOR ANSWERING, whoever asked it; what else it offers is in its menu. */
	if (item && item->data(ROLE_POLL).toBool() && id.size() == (int)FZN_MESSAGE_ID_LEN) {
		m_notice->offer(tr("A poll: choose an answer, or see who chose what."), tr("Open the poll"),
		                [this, id]() { (void)open_poll(id); });
		return;
	}
	/* SOMEBODY INTRODUCED, sec 2284: what they are to this user already, or the asking. */
	if (may_meet(item)) {
		const QByteArray raw = item->data(ROLE_RAW).toByteArray();
		QByteArray who;
		const QString name = fzn_person_introduced(raw.constData(), (size_t)raw.size(), &who);

		switch (met_already(who)) {
		case MET_CONTACT: m_notice->offer(tr("%1 is a contact of yours already.").arg(fzn_own_way(name)), QString(), nullptr); break;
		case MET_ASKED: m_notice->offer(tr("You asked %1 to be a contact, and they have not answered yet.").arg(fzn_own_way(name)), QString(), nullptr); break;
		case MET_NOT:
			m_notice->offer(tr("%1 is a contact of theirs, whom you can ask to be yours.").arg(fzn_own_way(name)), tr("Ask to be a contact"),
			                [this, id]() { (void)open_meet(id); });
			break;
		}
		return;
	}
	/* THIS USER'S OWN LINE, under an hour old, taken back instead, sec
	 * 1284 -- offered only where this user has unsend on. */
	if (may_unsend(item)) {
		m_notice->offer(tr("Take this line back, here and from them, within an hour of sending it."),
		                tr("Unsend"), [this, id]() { (void)unsend(id); });
		return;
	}
	/* SENT IN THIS USER'S NAME FROM A DEVICE THEY TOOK OUT, sec 2062: what they can do about it. */
	if (item && item->data(ROLE_TAKEN_OUT).toBool() && id.size() == (int)FZN_MESSAGE_ID_LEN) {
		m_notice->offer(tr("A device you took out sent this in your name. Ask them to mark it as not from you."),
		                tr("Not from me"), [this, id]() { (void)disown(id); });
		return;
	}
	if (id.size() == (int)FZN_MESSAGE_ID_LEN && !item->data(ROLE_UNSENT).toBool()) {
		m_notice->offer(tr("Answer this line with the next one you send."), tr("Reply"),
		                [this, id]() { reply_to(id); });
		return;
	}
	if (m_notice->offering())
		m_notice->clear();
}

bool fzn_conversation_view::may_unsend(const QListWidgetItem *item)
{
	const QByteArray id = item ? item->data(ROLE_ID).toByteArray() : QByteArray();
	const qulonglong now = m_now ? m_now : (qulonglong)time(NULL);
	fzn_rpc_config_get_resp_t on;

	if (id.size() != (int)FZN_MESSAGE_ID_LEN || item->data(ROLE_IN).toBool() || item->data(ROLE_UNSENT).toBool()
	    || item->data(ROLE_TAKEN_OUT).toBool())
		return false;
	const qulonglong sent = item->data(ROLE_AT).toULongLong();
	memset(&on, 0, sizeof on);
	return sent && now >= sent && now - sent < FZN_MESSAGE_UNSEND_WINDOW_MS / 1000u
	       && fzn_rpc_config_get(&m_rpc->c, "message.unsend", 14, &on) == FZN_RPC_OK && on.value_len == 2
	       && !memcmp(on.value, "on", 2);
}

/* THE WORDS OF A REACTION'S ENTRY in a line's menu. */
static QString react_words(const QString &reaction) { return QObject::tr("React %1").arg(reaction); }

/* AND OF WHAT IS DONE ABOUT WHOEVER WROTE IT, sec 2336, who is named: several write in a group. */
static QString block_words(const QListWidgetItem *item) { return QObject::tr("Block %1").arg(fzn_own_way(item->data(ROLE_WRITER_SAID).toString())); }
static QString unblock_words(const QListWidgetItem *item) { return QObject::tr("Unblock %1").arg(fzn_own_way(item->data(ROLE_WRITER_SAID).toString())); }
static QString ask_writer_words(const QListWidgetItem *item)
{
	return QObject::tr("Ask %1 to be a contact").arg(fzn_own_way(item->data(ROLE_WRITER_SAID).toString()));
}

QStringList fzn_conversation_view::line_actions(int row)
{
	QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;
	QStringList out;

	if (!item)
		return out;
	const QByteArray writer = item->data(ROLE_WRITER).toByteArray();
	if (item->data(ROLE_BLOCKED).toBool())
		return out << tr("Show the line") << unblock_words(item);
	const QByteArray ref = item->data(ROLE_FILE).toByteArray();
	const QByteArray sticker = item->data(ROLE_STICKER).toByteArray();
	const QByteArray id = item->data(ROLE_ID).toByteArray();
	if (!ref.isEmpty()) {
		fzn_rpc_blob_status_resp_t st;

		memset(&st, 0, sizeof st);
		out << (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) == FZN_RPC_OK && st.known
		                        && st.complete
		                ? tr("Save the file")
		                : tr("Get the file"));
		/* OPENED OR SHARED BY ANOTHER PROGRAM, sec 1991: got first where
		 * it is not here, and a copy handed on once whole. */
		out << fzn_open_words(FZN_OPEN_VIEW);
		if (fzn_can_open_file(FZN_OPEN_SHARE))
			out << fzn_open_words(FZN_OPEN_SHARE);
	}
	if (sticker.size() > 145 && item->data(ROLE_IN).toBool())
		out << tr("Keep this sticker pack");
	/* A FILE, A STICKER, ANY LINE BUT A CALL can be answered and reacted
	 * to -- the chosen line's single offer left a file or a sticker with
	 * no reply, and an own line with Unsend in its place. */
	if (item->data(ROLE_POLL).toBool() && id.size() == (int)FZN_MESSAGE_ID_LEN)
		out << tr("Vote, or see the votes");
	if (may_meet(item))
		out << tr("Ask to be a contact");
	if (id.size() == (int)FZN_MESSAGE_ID_LEN && !item->data(ROLE_UNSENT).toBool()) {
		out << tr("Reply");
		for (const QString &r : reactions())
			out << react_words(r);
		if (item->data(ROLE_REACTED).toBool())
			out << tr("Take back your reaction");
	}
	if (pictured(row))
		out << tr("Show the picture");
	if (voice_here(row) || playable(row))
		out << (voice_on(row) && m_voice->playing() ? tr("Pause") : tr("Play"));
	if (!line_words(row).isEmpty())
		out << tr("Copy");
	const QString link = line_link(row);
	if (!link.isEmpty())
		out << tr("Open %1").arg(QUrl(link).host());
	if (!item->data(ROLE_RAW).toByteArray().isEmpty())
		out << tr("Forward");
	if (may_edit(item))
		out << tr("Edit");
	if (may_unsend(item))
		out << tr("Unsend");
	if (item->data(ROLE_TAKEN_OUT).toBool() && id.size() == (int)FZN_MESSAGE_ID_LEN)
		out << tr("Not from me");
	/* WHO, BY NAME, sec 2157: of a line of one's own who has read it, with
	 * any reactions; of another's, who reacted. */
	if (id.size() == (int)FZN_MESSAGE_ID_LEN && !item->data(ROLE_UNSENT).toBool() && !item->data(ROLE_CALL).toBool()) {
		if (!item->data(ROLE_IN).toBool())
			out << tr("Who has read it");
		else if (item->data(ROLE_REACTIONS).toBool())
			out << tr("Who reacted");
	}
	/* KEPT PAST EVERY RULE AND EVERY CLEAR, sec 2185. */
	uint32_t stay = 0;
	uint8_t named[FZN_MESSAGE_ID_LEN];
	const QByteArray raw = item->data(ROLE_RAW).toByteArray();
	if (m_can_keep && id.size() == (int)FZN_MESSAGE_ID_LEN && !item->data(ROLE_UNSENT).toBool()
	    && !fzn_message_fade_parse(raw.constData(), (size_t)raw.size(), &stay))
		out << (item->data(ROLE_KEPT).toBool() ? tr("Keep no more") : tr("Keep"));
	/* AT THE TOP FOR EVERYBODY, sec 2277: a line that says something, and no word about another. */
	if (m_can_pin && id.size() == (int)FZN_MESSAGE_ID_LEN && !item->data(ROLE_UNSENT).toBool()
	    && !item->data(ROLE_CALL).toBool() && !raw.isEmpty() && !fzn_message_fade_parse(raw.constData(), (size_t)raw.size(), &stay)
	    && !fzn_message_pin_parse(raw.constData(), (size_t)raw.size(), named))
		out << (id == m_pin->id() ? tr("Unpin") : tr("Pin for everybody"));
	/* ANY LINE, whoever sent it and however old, sec 2158; not a past call. */
	if (id.size() == (int)FZN_MESSAGE_ID_LEN)
		out << tr("Delete for me") << tr("Choose several");
	/* WHOEVER WROTE IT, sec 2336: what the group's own page offers of a member, here where they are
	 * met. After what is done with the line, and not where the node is from before blocking. */
	if (!writer.isEmpty() && m_can_block) {
		const QByteArray key = item->data(ROLE_WRITER_KEY).toByteArray();
		const bool blocked = m_blocked->hides(writer.constData(), (size_t)writer.size()) || (!key.isEmpty() && m_blocked->holds(key));

		if (by_digits(writer) && !blocked)
			out << ask_writer_words(item);
		out << (blocked ? unblock_words(item) : block_words(item));
	}
	return out;
}

QString fzn_conversation_view::line_words(int row) const
{
	const QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;

	/* SOMEBODY INTRODUCED, by the name: the key is nothing a person reads. */
	if (item && item->data(ROLE_PERSON).toBool()) {
		const QByteArray raw = item->data(ROLE_RAW).toByteArray();

		return fzn_person_introduced(raw.constData(), (size_t)raw.size());
	}

	/* A POLL'S ARE its question and its answers, without the head they are sent under. */
	if (item && item->data(ROLE_POLL).toBool()) {
		const QByteArray raw = item->data(ROLE_RAW).toByteArray();
		fzn_message_poll_t poll;

		return fzn_message_poll_parse(raw.constData(), (size_t)raw.size(), &poll)
		               ? QString::fromUtf8(raw.mid((int)(poll.question - raw.constData())))
		               : QString();
	}
	/* A FILE has the words it came with, sec 2290, and a sticker a reference and none of its own. */
	return !item || !item->data(ROLE_STICKER).toByteArray().isEmpty() ? QString()
	                                                                  : said_with(item->data(ROLE_RAW).toByteArray());
}

QString fzn_conversation_view::line_link(int row) const
{
	static const QRegularExpression LINK(QStringLiteral("\\bhttps?://[^\\s<>\"]+"),
	                                     QRegularExpression::CaseInsensitiveOption);
	QString at = LINK.match(line_words(row)).captured();

	/* THE SENTENCE'S OWN END is no part of it. */
	while (!at.isEmpty() && QStringLiteral(".,;:!?)'").contains(at.back()))
		at.chop(1);
	const QUrl url(at, QUrl::StrictMode);
	/* NAMED IN THE MENU BY WHERE IT GOES: one with a user before its host is
	 * written to be read as another. */
	return url.isValid() && !url.host().isEmpty() && url.userInfo().isEmpty() ? at : QString();
}

void fzn_conversation_view::on_open_link(std::function<bool(const QString &url)> open)
{
	m_open_link = std::move(open);
}

QStringList fzn_conversation_view::forward_to()
{
	QStringList out;

	for (const fzn_send_place &p : send_places())
		out << p.name;
	return out;
}

/* EVERY OTHER CONVERSATION, contacts by name and then groups, each with whose the name is. */
QVector<fzn_send_place> fzn_conversation_view::send_places()
{
	fzn_rpc_peer_list_resp_t peers;
	fzn_rpc_group_list_resp_t groups;
	QVector<fzn_send_place> out, named;
	const QByteArray here = typing_key();
	const auto add = [this, &here](QVector<fzn_send_place> *to, const QString &name, const uint8_t *key) {
		const QByteArray whose((const char *)key, 32);

		/* THE ONE SHOWN, by its key where that is known: another by its name is not it. */
		if (!name.isEmpty() && (here.size() == 32 ? whose != here : name != m_contact))
			*to << fzn_send_place{ name, whose };
	};
	const auto by_name = [](const fzn_send_place &a, const fzn_send_place &b) {
		const int c = a.name.compare(b.name, Qt::CaseInsensitive);

		return c ? c < 0 : a.key < b.key;
	};

	memset(&peers, 0, sizeof peers);
	memset(&groups, 0, sizeof groups);
	if (fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
		for (size_t i = 0; i < peers.count; i++) /* NOT ONE REMOVED, sec 2297, to whom nothing goes */
			if (peers.entries[i].state == FZN_RPC_CONTACT_ACTIVE)
				add(&out, QString::fromUtf8(peers.entries[i].name, (int)peers.entries[i].name_len), peers.entries[i].root_pubkey);
	free(peers.entries);
	if (fzn_rpc_group_list(&m_rpc->c, &groups) == FZN_RPC_OK)
		for (size_t i = 0; i < groups.count; i++)
			add(&named, QLatin1Char('@') + QString::fromUtf8(groups.entries[i].name, (int)groups.entries[i].name_len),
			    groups.entries[i].chat_id);
	fzn_rpc_group_list_release(&groups);
	std::sort(out.begin(), out.end(), by_name);
	std::sort(named.begin(), named.end(), by_name);
	return out + named;
}

bool fzn_conversation_view::forward(int row, const QString &conversation, const QByteArray &key)
{
	const QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;
	const QByteArray raw = item ? item->data(ROLE_RAW).toByteArray() : QByteArray();
	const QByteArray ref = item ? item->data(ROLE_FILE).toByteArray() : QByteArray();

	if (raw.isEmpty() || conversation.isEmpty())
		return false;
	/* SOMEBODY INTRODUCED, sec 2284: whoever reads it asks them through this user, which only
	 * a contact of theirs can carry. */
	if (item->data(ROLE_PERSON).toBool()) {
		QByteArray who;
		const QString name = fzn_person_introduced(raw.constData(), (size_t)raw.size(), &who);

		if (met_already(who) != MET_CONTACT) {
			m_notice->say(tr("%1 is no contact of yours yet, so nobody could ask them through you.").arg(fzn_own_way(name)));
			return false;
		}
	}
	if (!ref.isEmpty()) {
		const bool group = conversation.startsWith(QLatin1Char('@'));
		const QByteArray to = fzn_gui_who(key, false, group ? conversation.mid(1) : conversation), name = ref.mid(72);
		fzn_rpc_blob_status_resp_t st;

		/* THE FILE GOES FROM HERE: its sender gave it to this conversation and
		 * to no other, so a reference alone would be one nobody may follow. */
		memset(&st, 0, sizeof st);
		if (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) != FZN_RPC_OK || !st.known
		    || !st.complete) {
			m_notice->say(tr("Get the file first: it is sent on from here."));
			return false;
		}
		/* WITH THE WORDS IT CAME WITH, sec 2290, as a line of words is sent on whole. */
		const QByteArray words = fzn_file_words(raw);
		if (fzn_rpc_message_attach_words(&m_rpc->c, to.constData(), (size_t)to.size(), group ? 1 : 0,
		                                 (const uint8_t *)ref.constData(), name.constData(), (size_t)name.size(),
		                                 words.constData(), (size_t)words.size(), nullptr)
		    != FZN_RPC_OK) {
			m_notice->say(fzn_gui_by_name(failed_words(m_rpc), key, fzn_conversation_name(conversation)));
			return false;
		}
	} else if (!send_line_to(conversation, raw, key)) {
		return false;
	}
	m_notice->say_briefly(tr("Sent on to %1.").arg(fzn_conversation_name(conversation)));
	return true;
}

int fzn_conversation_view::row_still(const QString &key, const QString &conversation) const
{
	for (int i = 0; conversation == m_contact && i < m_lines->count(); i++)
		if (choice_key(m_lines->item(i)) == key)
			return i;
	return -1;
}

void fzn_conversation_view::choose_several(int row)
{
	if (!m_several->choosing()) {
		select_line(-1);
		m_ticked.clear();
		m_several->choose(true);
	}
	if (!tick(row))
		show_ticks();
}

void fzn_conversation_view::choose_no_more()
{
	if (!m_several->choosing())
		return;
	m_ticked.clear();
	m_several->choose(false);
	show_ticks();
}

bool fzn_conversation_view::tick(int row)
{
	const QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;

	if (!item || !m_several->choosing() || item->data(ROLE_ID).toByteArray().size() != (int)FZN_MESSAGE_ID_LEN)
		return false;
	const QString key = choice_key(item);
	if (!m_ticked.remove(key))
		m_ticked.insert(key);
	show_ticks();
	return true;
}

QList<int> fzn_conversation_view::ticked() const
{
	QList<int> out;

	for (int i = 0; !m_ticked.isEmpty() && i < m_lines->count(); i++)
		if (m_ticked.contains(choice_key(m_lines->item(i))))
			out << i;
	return out;
}

/* THE BOXES AS WHAT IS CHOSEN HAS THEM, a screen reader's too, after each thing that draws
 * the lines again; a line that went is chosen no more. */
void fzn_conversation_view::show_ticks()
{
	const bool choosing = m_several->choosing();
	QSet<QString> still;
	int sendable = 0;

	for (int i = 0; i < m_lines->count(); i++) {
		QListWidgetItem *item = m_lines->item(i);
		const QString key = choosing ? choice_key(item) : QString();
		const bool on = choosing && m_ticked.contains(key);
		const QVariant box = choosing && item->data(ROLE_ID).toByteArray().size() == (int)FZN_MESSAGE_ID_LEN
		                             ? QVariant(on ? Qt::Checked : Qt::Unchecked)
		                             : QVariant();

		if (on) {
			still.insert(key);
			sendable += !item->data(ROLE_RAW).toByteArray().isEmpty();
		}
		/* AND HEARD, a row's box not being told of (sec 2450): Qt tells of one the row itself ticks. */
		const QVariant read = on ? QVariant(tr("%1, chosen").arg(item->text())) : QVariant();

		if (item->data(Qt::AccessibleTextRole) != read)
			item->setData(Qt::AccessibleTextRole, read);
		if (item->data(Qt::CheckStateRole) == box)
			continue;
		/* TICKED BY THE LINE, so not by its box as well, which would undo it. */
		item->setFlags(item->flags() & ~Qt::ItemIsUserCheckable);
		item->setData(Qt::CheckStateRole, box);
	}
	m_ticked = still;
	m_several->tell((int)still.size(), sendable);
}

QString fzn_conversation_view::several_words() const
{
	QStringList out;

	for (const int row : ticked()) {
		const QListWidgetItem *item = m_lines->item(row);
		const QVariant from = item->data(ROLE_ROW_WORDS);
		const QString words = line_words(row);

		/* WHAT THE ROW HOLDS FOR SHOWING is not copied: one of its marks, never ended, turned whatever
		 * it was put down before. */
		out << (from.isValid() && !words.isEmpty() ? fzn_not_apart(item->text().left(from.toInt())) + words
		                                           : fzn_not_apart(item->text().left(item->data(ROLE_ROW_SAYS).toInt())));
	}
	return out.join(QLatin1Char('\n'));
}

/* WHOM TO SEND LINES ON TO, sec 2291: asked in the lines' place, of one or of all ticked. Each
 * by what it is and not its row, as the list is read again while it is asked. */
bool fzn_conversation_view::ask_send_on(const QStringList &lines)
{
	const QVector<fzn_send_place> places = send_places();

	if (lines.isEmpty())
		return false;
	if (places.isEmpty()) {
		m_notice->say(tr("There is nobody else to send it to."));
		return false;
	}
	close_pages();
	m_on_lines = lines;
	m_on_went.clear();
	QString ask;
	if (lines.size() == 1) {
		/* ITS OWN WORDS, which are all that goes: not what it answered, nor who reacted. */
		const QByteArray raw = m_lines->item(row_still(lines[0], m_contact))->data(ROLE_RAW).toByteArray();

		ask = fzn_line_brief(raw.constData(), (size_t)raw.size(), m_hidden_file_words).simplified();
		ask = tr("Send \"%1\" on to:").arg(ask.size() > 60 ? ask.left(59) + QChar(0x2026) : ask);
	} else {
		ask = tr("Send %n line(s) on to:", nullptr, (int)lines.size());
	}
	m_send_on->open(ask, places);
	return true;
}

/* EACH LINE TO EACH CONVERSATION, one a step, the oldest first. What has gone somewhere is not
 * sent there again: those it did not reach stay ticked, with why, and "Send on" is for them alone. */
void fzn_conversation_view::send_on(const QVector<fzn_send_place> &to)
{
	struct going {
		QVector<fzn_send_place> to;
		QStringList lines;
		int at = 0, line = 0;
		QVector<QString> why; /* of each, the first thing that stopped a line */
	};
	auto g = std::make_shared<going>();

	g->to = to;
	g->lines = m_on_lines;
	g->why.resize(to.size());
	m_sending_on->start(
	        [this, g]() {
		        const fzn_send_place &p = g->to[g->at];
		        const QString line = g->lines[g->line];
		        const QString went = line + QLatin1Char('\n') + p.name + QLatin1Char('\n') + QString::fromLatin1(p.key.toHex());

		        if (!m_on_went.contains(went)) {
			        const int row = row_still(line, m_contact);

			        if (row >= 0 && forward(row, p.name, p.key))
				        m_on_went.insert(went);
			        else if (g->why[g->at].isEmpty())
				        g->why[g->at] = row < 0 ? tr("the line is here no more") : m_notice->text();
		        }
		        if (++g->line == g->lines.size()) {
			        g->line = 0;
			        g->at++;
		        }
		        if (g->at < g->to.size())
			        return (int)FZN_WORK_MORE;
		        QVector<fzn_send_place> left;
		        QStringList there, not_there;
		        for (int i = 0; i < g->to.size(); i++) {
			        const QString who = fzn_conversation_name(g->to[i].name);

			        if (g->why[i].isEmpty()) {
				        there << who;
				        continue;
			        }
			        left << g->to[i];
			        not_there << tr("Not to %1: %2").arg(fzn_own_way(who), g->why[i]);
		        }
		        const QString who = QLocale().createSeparatedList(there);
		        const QString sent = there.isEmpty() ? QString()
		                             : g->lines.size() == 1
		                                     ? tr("Sent on to %1.").arg(fzn_own_way(who))
		                                     : tr("%n line(s) sent on to %1.", nullptr, (int)g->lines.size()).arg(fzn_own_way(who));
		        if (left.isEmpty()) {
			        m_on_lines.clear();
			        m_send_on->close_it();
			        choose_no_more();
			        m_notice->say_briefly(sent);
			        return (int)FZN_WORK_DONE;
		        }
		        /* SAID ON THE PAGE, over who is still ticked; the notice would say it twice. */
		        m_notice->clear();
		        m_send_on->left(left, (QStringList(sent) + not_there).join(QLatin1Char('\n')).trimmed());
		        return (int)FZN_WORK_DONE;
	        },
	        [this]() { m_notice->say(tr("Stopped. What had gone already stays sent.")); });
}

void fzn_conversation_view::ask_delete_several()
{
	const QByteArray in = open_who();
	const int n = (int)ticked().size();

	if (!n)
		return;
	m_notice->offer(m_contact.startsWith(QLatin1Char('@'))
	                        ? tr("Delete %n line(s) on all your devices? The rest of the group keep theirs.", nullptr, n)
	                        : tr("Delete %n line(s) on all your devices? %1 keeps theirs.", nullptr, n)
	                                  .arg(fzn_conversation_name(m_contact)),
	                tr("Delete"), [this, in, n]() {
		                /* AS MANY AS WERE ASKED ABOUT, or asked again. */
		                if (in == open_who() && n == (int)ticked().size())
			                (void)delete_several();
	                });
}

bool fzn_conversation_view::delete_several()
{
	const QByteArray who = open_who();
	const QList<int> rows = ticked();
	QString refused;
	int gone = 0;

	for (const int row : rows) {
		const QListWidgetItem *item = m_lines->item(row);
		const QByteArray id = item->data(ROLE_ID).toByteArray();

		if (fzn_rpc_message_let_go(&m_rpc->c, who.constData(), (size_t)who.size(), item->data(ROLE_IN).toBool() ? 0 : 1,
		                           (const uint8_t *)id.constData())
		    != FZN_RPC_OK) {
			/* ONE REFUSED, as one that has gone since, is passed by, sec 2420: the lines after
			 * it stayed, and nothing said that those before it had gone. */
			if (refused.isEmpty())
				refused = failed_words(m_rpc);
			if (fzn_gui_rpc_unanswered(m_rpc))
				break;
			continue;
		}
		m_held->let_go.insert(id);
		m_ticked.remove(choice_key(item));
		gone++;
	}
	if (refused.isEmpty())
		choose_no_more();
	refresh();
	if (!refused.isEmpty())
		m_notice->say(gone ? tr("%1 of %2 lines deleted for you. The rest were not: %3").arg(gone).arg(rows.size()).arg(refused)
		                   : refused);
	else
		m_notice->say_briefly(tr("%n line(s) deleted for you. Your other devices follow as they are heard from.", nullptr, gone));
	return refused.isEmpty() && gone;
}

/* ONE LINE OF SOMEBODY BLOCKED, shown until the conversation is opened again. */
bool fzn_conversation_view::show_blocked(const QByteArray &id)
{
	if (id.isEmpty())
		return false;
	m_held->unhidden.insert(id);
	m_chosen.clear();
	return refresh();
}

bool fzn_conversation_view::line_act(int row, const QString &action)
{
	QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;

	if (!item || !line_actions(row).contains(action))
		return false;
	const QByteArray id = item->data(ROLE_ID).toByteArray();
	select_line(row);
	if (action == tr("Show the line"))
		return show_blocked(id);
	if (const QByteArray writer = item->data(ROLE_WRITER).toByteArray(); !writer.isEmpty()) {
		const QString said = item->data(ROLE_WRITER_SAID).toString();
		const QByteArray key = item->data(ROLE_WRITER_KEY).toByteArray();

		if (action == block_words(item) || action == unblock_words(item)) {
			if (action == block_words(item))
				return ask_block(writer, key, said);
			if (!key.isEmpty())
				return block_writer(key, said, false);
			for (const fzn_blocked_people::one &p : m_blocked->rows())
				if (p.key.left(8).toHex() == writer)
					return block_writer(QByteArray(p.key), said, false);
			return false;
		}
		if (action == ask_writer_words(item))
			return open_member_ask(writer, key, said);
	}
	if (action == tr("Save the file"))
		return save_to(QString());
	if (action == tr("Get the file"))
		return fetch();
	if (action == fzn_open_words(FZN_OPEN_VIEW) || action == fzn_open_words(FZN_OPEN_SHARE))
		return open_file(item->data(ROLE_FILE).toByteArray(),
		                 action == fzn_open_words(FZN_OPEN_SHARE) ? FZN_OPEN_SHARE : FZN_OPEN_VIEW);
	if (action == tr("Keep this sticker pack"))
		return keep_pack();
	if (action == tr("Reply")) {
		reply_to(id);
		return true;
	}
	if (action == tr("Vote, or see the votes"))
		return open_poll(id);
	if (action == tr("Ask to be a contact"))
		return open_meet(id);
	if (action == tr("Take back your reaction"))
		return react(id, QString());
	if (action == tr("Unsend"))
		return unsend(id);
	if (action == tr("Not from me"))
		return disown(id);
	if (action == tr("Keep") || action == tr("Keep no more"))
		return keep(id, item->data(ROLE_IN).toBool(), action == tr("Keep"));
	if (action == tr("Pin for everybody"))
		return pin(id);
	if (action == tr("Unpin")) {
		ask_unpin();
		return true;
	}
	if (action == tr("Delete for me")) {
		const bool came = item->data(ROLE_IN).toBool();
		const QByteArray in = open_who();

		/* ASKED FIRST, beside the line, saying whose copies go. */
		m_notice->offer(m_contact.startsWith(QLatin1Char('@'))
		                        ? tr("Delete this line on all your devices? The rest of the group keep theirs.")
		                        : tr("Delete this line on all your devices? %1 keeps theirs.")
		                                  .arg(fzn_conversation_name(m_contact)),
		                tr("Delete"), [this, id, came, in]() {
			                if (in == open_who())
				                (void)delete_for_me(id, came);
		                });
		return true;
	}
	if (action == tr("Choose several")) {
		choose_several(row);
		return true;
	}
	if (action == tr("Edit"))
		return edit_line(id);
	if (action == tr("Who has read it") || action == tr("Who reacted"))
		return show_people(row, id);
	if (action == tr("Play") || action == tr("Pause"))
		return play_voice(row) || play_line(row);
	if (action == tr("Show the picture"))
		return show_picture(row);
	if (action == tr("Copy")) {
		QApplication::clipboard()->setText(line_words(row));
		m_notice->say(tr("Copied."));
		return true;
	}
	if (action == tr("Forward")) {
		return ask_send_on({ choice_key(item) });
	}
	if (action == tr("Open %1").arg(QUrl(line_link(row)).host())) {
		const QString link = line_link(row);
		if (m_open_link ? m_open_link(link) : QDesktopServices::openUrl(QUrl(link, QUrl::StrictMode)))
			return true;
		m_notice->say(tr("Nothing here opens a link."));
		return false;
	}
	for (const QString &r : reactions())
		if (action == react_words(r))
			return react(id, r);
	return false;
}

bool fzn_conversation_view::fetch()
{
	QListWidgetItem *item = m_lines->currentItem();
	QByteArray ref = item ? item->data(ROLE_FILE).toByteArray() : QByteArray();
	fzn_rpc_blob_fetch_resp_t out;

	if (ref.isEmpty())
		return false;
	if (fzn_rpc_blob_fetch_ref(&m_rpc->c, (const uint8_t *)ref.constData(),
	                           (const uint8_t *)ref.constData() + 32, file_size(ref), &out)
	    != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	/* THE SIZE IS THE SENDER'S CLAIM, said as one; the fetch checks the
	 * file's own tree, so a lie fails there (sec 794). */
	const QString said = tr("Asked for the file, said to be %1. It arrives in the background.")
	                             .arg(fzn_size_words(file_size(ref)));
	m_notice->say(said);
	QString where;
	for (const pending_save &p : m_pending)
		if (p.ref == ref && !p.how)
			where = p.where;
	follow(ref, where, said);
	return true;
}

/* THE NOTICE FOLLOWS THE FILE, sec 1998: its words now, and the file. */
void fzn_conversation_view::follow(const QByteArray &ref, const QString &where, const QString &said)
{
	m_following.ref = ref;
	m_following.where = where;
	m_following.said = said;
}

/* HOW FAR A FILE ON ITS WAY IS, in words: its bytes here of all -- by its
 * leaves, the last one short -- then why it stopped where the node says, or
 * how long nothing more has come where that is a minute or more. `*stuck`
 * where either: then it is worth asking again. */
QString fzn_conversation_view::arriving_words(const QByteArray &ref, const fzn_rpc_blob_status_resp_t &st,
                                              const QString &where, bool *stuck)
{
	const QString name = QString::fromUtf8(ref.mid(72));
	const quint64 total = st.byte_len ? st.byte_len : file_size(ref);
	const quint64 here = st.leaf_count ? (quint64)((double)total * (double)st.leaves_held / (double)st.leaf_count) : 0;
	const qint64 now = m_now ? (qint64)m_now : QDateTime::currentSecsSinceEpoch();
	const QByteArray root = ref.left(32);
	auto at = m_arrival.constFind(root);

	if (at == m_arrival.constEnd() || at.value().first != st.leaves_held)
		at = m_arrival.insert(root, qMakePair((quint64)st.leaves_held, now));
	const qint64 still = now - at.value().second;
	QString words = where.isEmpty()
	                        ? tr("%1: %2 of %3 here so far.").arg(fzn_own_way(name), fzn_size_words(here), fzn_size_words(total))
	                        : tr("%1: %2 of %3 here so far; it is saved to %4 once whole.")
	                                  .arg(fzn_own_way(name), fzn_size_words(here), fzn_size_words(total), fzn_own_way(fzn_picked_shown(where)));
	*stuck = false;
	if (st.why[0]) {
		words += QLatin1Char(' ') + tr("It stopped here: %1.").arg(QString::fromUtf8(st.why));
		*stuck = true;
	} else if (still >= 60) {
		words += QLatin1Char(' ') + tr("Nothing more of it for %n minute(s).", nullptr, (int)(still / 60));
		*stuck = true;
	}
	return words;
}

bool fzn_conversation_view::follow_arriving()
{
	fzn_rpc_blob_status_resp_t st;

	/* A SAVE OR A SEND HAS THE NOTICE, sec 1710; and other words in it are
	 * the person's next act, or their Dismiss: the file let go. */
	if (m_following.ref.isEmpty() || working())
		return false;
	if (m_notice->text() != m_following.said) {
		m_following = following();
		return false;
	}
	const QByteArray ref = m_following.ref;
	const QString where = m_following.where;
	memset(&st, 0, sizeof st);
	if (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) != FZN_RPC_OK || !st.known)
		return false;
	if (st.complete) {
		m_following = following();
		/* TO BE SAVED WHERE ASKED: the save that lands it says so. */
		if (!where.isEmpty())
			return false;
		m_notice->offer(tr("%1, %2, is here.").arg(fzn_own_way(QString::fromUtf8(ref.mid(72))), fzn_size_words(st.byte_len)),
		                tr("Save the file"), [this, ref]() {
			                QListWidgetItem *item = m_lines->currentItem();
			                if (item && item->data(ROLE_FILE).toByteArray() == ref) {
				                (void)save_to(QString());
				                return;
			                }
			                const QString to = QFileDialog::getSaveFileName(this, tr("Save the file"),
			                                                                QString::fromUtf8(ref.mid(72)));
			                if (!to.isEmpty())
				                (void)save_ref(ref, to);
		                });
		return true;
	}
	bool stuck = false;
	const QString text = arriving_words(ref, st, where, &stuck);
	if (text == m_following.said)
		return false;
	auto again = [this, ref]() {
		fzn_rpc_blob_fetch_resp_t out;
		const uint8_t *root = (const uint8_t *)ref.constData();
		if (fzn_rpc_blob_fetch_ref(&m_rpc->c, root, root + 32, file_size(ref), &out) != FZN_RPC_OK)
			m_notice->say(failed_words(m_rpc));
		else
			follow(ref, m_following.where, QString());
	};
	if (stuck)
		m_notice->offer(text, tr("Ask again"), again);
	else
		m_notice->offer(text, QString(), nullptr);
	m_following.said = text;
	return true;
}

bool fzn_conversation_view::open_line(int row, const QString &save_path)
{
	QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;
	const QByteArray ref = item ? item->data(ROLE_FILE).toByteArray() : QByteArray();
	fzn_rpc_blob_status_resp_t st;

	if (ref.isEmpty())
		return false;
	select_line(row);
	/* HERE WHOLE, SAVED; otherwise asked for, and a second tap once it has
	 * come saves it -- one action where there were a choice and two
	 * buttons (fuzzypickles' 1700Z item 4). */
	memset(&st, 0, sizeof st);
	if (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) == FZN_RPC_OK && st.known
	    && st.complete)
		return save_to(save_path);
	/* NOT HERE YET: where to put it asked now, and written there when it
	 * lands (sec 1526) -- the person was told to come back and tap again
	 * (fuzzypickles' 0950Z item 4). */
	QString where = save_path;
	QPointer<fzn_conversation_view> here(this);
	if (where.isEmpty())
		where = QFileDialog::getSaveFileName(this, tr("Save the file when it arrives"),
		                                     QString::fromUtf8(ref.mid(72)));
	/* CLOSED UNDER THE DIALOG, which says no place then: fetched for nobody. */
	if (!here)
		return false;
	return where.isEmpty() ? fetch() : save_file(ref, where);
}

int fzn_conversation_view::pending_saves() const { return m_pending.size(); }

/* EACH FILE WAITING, written once whole; one the node no longer knows, or
 * that could not be written, said and let go. */
int fzn_conversation_view::land_pending(int within_ms)
{
	int landed = 0, asked = 0;
	QElapsedTimer since;

	/* EACH IN ITS TURN from where the last look ended, and no more of them than the time
	 * allows: a slow node asked for all of ten files held the window for good. */
	since.start();
	for (int left = m_pending.size(), i = left ? m_pending_turn % left : 0; left > 0 && !m_pending.isEmpty(); left--) {
		if (within_ms >= 0 && asked && since.elapsed() >= within_ms)
			break;
		i %= m_pending.size();
		asked++;
		m_pending_turn = i + 1;
		const pending_save p = m_pending.value(i);
		fzn_rpc_blob_status_resp_t st;

		memset(&st, 0, sizeof st);
		if (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)p.ref.constData(), &st) != FZN_RPC_OK) {
			i++;
			continue;
		}
		/* NOT YET WHOLE -- OR NOT YET KNOWN, sec 1551: right after the ask,
		 * with its holder away, the node may know nothing of the file yet,
		 * and the wait was dropped unsaid where the person had been told
		 * "saved when it arrives" (fuzzypickles' 20261129T1116Z). It waits
		 * until whole; after FZN_PENDING_SAVE_S it is let go, and said. */
		if (!st.known || !st.complete) {
			if (QDateTime::currentSecsSinceEpoch() - p.asked_at < FZN_PENDING_SAVE_S) {
				i++;
				continue;
			}
			m_pending.removeAt(i);
			m_pending_turn = i;
			m_notice->say(tr("%1 did not arrive within a day and is no longer waited for; open it again to "
			                 "ask once more.")
			                      .arg(fzn_own_way(QString::fromUtf8(p.ref.mid(72)))));
			continue;
		}
		m_pending.removeAt(i);
		m_pending_turn = i;
		if (save_ref(p.ref, p.where, p.how))
			landed++;
	}
	return landed;
}

bool fzn_conversation_view::save_to(const QString &path)
{
	QListWidgetItem *item = m_lines->currentItem();
	QByteArray ref = item ? item->data(ROLE_FILE).toByteArray() : QByteArray();

	if (ref.isEmpty())
		return false;
	QString where = path;
	if (where.isEmpty())
		where = QFileDialog::getSaveFileName(this, tr("Save the file"),
		                                     QString::fromUtf8(ref.mid(72)));
	if (where.isEmpty())
		return false;
	/* SAVED NOW: a wait for it to land let go, so it is not written twice
	 * -- a wait to open it kept, which is another act. */
	for (int i = m_pending.size(); i-- > 0;)
		if (m_pending.value(i).ref == ref && !m_pending.value(i).how)
			m_pending.removeAt(i);
	return save_ref(ref, where);
}

/* SAVES WHILE THE PERSON GOES ON, sec 1710: a part a request (sec 1706),
 * a step each from the event loop, one save after another as they are
 * asked for or land; how much is out offered with its Stop. */
bool fzn_conversation_view::save_ref(const QByteArray &ref, const QString &where, int how)
{
	if (!m_saving)
		m_saving = new saving;
	m_saving->queue.append({ ref, where, how });
	if (!m_work->running())
		m_work->start([this]() { return save_step(); }, [this]() { save_stopped(); });
	return true;
}

int fzn_conversation_view::save_step()
{
	saving *s = m_saving;
	fzn_rpc_blob_export_resp_t out;
	uint64_t next = 0;

	if (s->queue.isEmpty())
		return FZN_WORK_DONE;
	const saving::one &one = s->queue.first();
	auto next_save = [this, s]() {
		s->let_go();
		s->queue.removeFirst();
		return s->queue.isEmpty() ? (int)FZN_WORK_DONE : (int)FZN_WORK_MORE;
	};
	if (!s->begun) {
		s->staged = new QTemporaryFile(fzn_staged_template("save"));
		const QString node_path = fzn_stage_out(one.where, *s->staged);
		if (node_path.isEmpty()) {
			m_notice->say(tr("%1 could not be written: %2").arg(fzn_own_way(fzn_picked_shown(one.where)), s->staged->errorString()), true);
			return next_save();
		}
		s->at = node_path.toUtf8();
		s->begun = true;
	}
	if (fzn_rpc_blob_export_part(&m_rpc->c, (const uint8_t *)one.ref.constData(),
	                             (const uint8_t *)one.ref.constData() + 32, s->at.constData(), (size_t)s->at.size(),
	                             s->from, &next, &out)
	    != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		if (s->from)
			QFile::remove(QString::fromUtf8(s->at));
		return next_save();
	}
	s->from = next;
	if (next) {
		m_notice->offer(tr("Saving: %1 of %2...").arg(fzn_size_words(next), fzn_size_words(out.byte_len)),
		                tr("Stop saving"), [this]() { m_work->cancel(); });
		return FZN_WORK_MORE;
	}
	if (!fzn_stage_out_done(one.where, *s->staged))
		m_notice->say(tr("%1 could not be written.").arg(fzn_own_way(fzn_picked_shown(one.where))), true);
	else if (one.how)
		hand_on(one.ref, one.how, one.where);
	else
		offer_saved(tr("Saved %1 to %2.").arg(fzn_size_words(out.byte_len), fzn_own_way(fzn_picked_shown(one.where))), one.where);
	return next_save();
}

/* SAVED, AND OPENED FROM HERE (fuzzypickles' media walk, item 5, sec 1998):
 * Open, and Show in folder where it is a path on this machine -- a phone's
 * content:// target has no folder to show. Told the host's log as what the
 * save came to (sec 1533), then offered. */
void fzn_conversation_view::offer_saved(const QString &text, const QString &where)
{
	const bool here = QFileInfo(where).isAbsolute() && !where.startsWith(QLatin1String("content:"));
#ifdef Q_OS_ANDROID
	const bool folder = here && m_open_file;
#else
	const bool folder = here;
#endif
	m_notice->told(text);
	/* NOT OPENED FROM HERE WHERE OPENING WOULD RUN IT, sec 2038: saved, and
	 * its folder offered; said why there is no Open. */
	const QString runs = fzn_open_runs(where, qtkit_picked_name(where));
	if (!runs.isEmpty()) {
		const QString why = tr("%1 It is %2, so it is not opened from here: opening it would run it.")
		                            .arg(text, runs);
		if (folder) {
			m_notice->told(why);
			m_notice->offer(why, tr("Show in folder"), [this, where]() { (void)open_saved(where, true); });
		} else {
			m_notice->say(why);
		}
		return;
	}
	m_notice->offer(text, tr("Open"), [this, where]() { (void)open_saved(where, false); },
	                folder ? tr("Show in folder") : QString(), [this, where]() { (void)open_saved(where, true); });
}

void fzn_conversation_view::on_open_file(std::function<bool(const QString &path, bool folder)> open)
{
	m_open_file = std::move(open);
}

bool fzn_conversation_view::open_saved(const QString &where, bool folder)
{
	if (where.isEmpty())
		return false;
	/* NEVER RUN FROM HERE, sec 2038: the host's opener or the desktop's. */
	const QString runs = folder ? QString() : fzn_open_runs(where, qtkit_picked_name(where));
	if (!runs.isEmpty()) {
		m_notice->say(fzn_open_refused_words(fzn_picked_shown(where), runs));
		return false;
	}
	if (m_open_file ? m_open_file(where, folder)
	                : QDesktopServices::openUrl(where.startsWith(QLatin1String("content:"))
	                                                    ? QUrl(where)
	                                                    : QUrl::fromLocalFile(folder ? QFileInfo(where).absolutePath()
	                                                                                 : where)))
		return true;
	m_notice->say(folder ? tr("Nothing here shows the folder %1.").arg(QFileInfo(where).absolutePath())
	                     : tr("Nothing here opens %1.").arg(fzn_own_way(fzn_picked_shown(where))));
	return false;
}

void fzn_conversation_view::on_pick_files(std::function<QStringList()> pick) { m_pick_files = std::move(pick); }

/* SEVERAL, ONE AFTER ANOTHER, as files dropped go (sec 1774). */
bool fzn_conversation_view::send_files_to(const QString &conversation, QStringList paths)
{
	paths.removeAll(QString());
	mean(conversation, whose(conversation), paths);
	return begin_files(conversation, paths);
}

/* THOSE WHOSE PLACE TO GO IS KNOWN, now or again. */
bool fzn_conversation_view::begin_files(const QString &conversation, const QStringList &paths)
{
	if (paths.isEmpty() || conversation.isEmpty())
		return false;
	if (working()) {
		m_notice->say(tr("A file is being sent; wait for it, or stop it."));
		return false;
	}
	begin_batch(conversation, paths);
	return true;
}

/* A BATCH BEGUN: what came of the files before is let go of, and these
 * counted as they go. */
void fzn_conversation_view::begin_batch(const QString &conversation, const QStringList &paths)
{
	m_batch = sending_batch();
	m_batch.total = (int)paths.size();
	m_to_send = paths;
	m_to_send_to = conversation;
	send_next_file();
}

/* STOPPED: the save running and every one waiting let go, said. */
void fzn_conversation_view::save_stopped()
{
	saving *s = m_saving;
	const QString where = s->queue.isEmpty() ? QString() : s->queue.first().where;

	if (s->begun && s->from)
		QFile::remove(QString::fromUtf8(s->at));
	const bool opening = !s->queue.isEmpty() && s->queue.first().how;
	s->let_go();
	s->queue.clear();
	m_notice->say(opening ? tr("Stopped getting %1 ready to open; nothing was kept.").arg(fzn_own_way(qtkit_picked_name(where)))
	                      : tr("Stopped saving %1; nothing was kept.").arg(fzn_own_way(fzn_picked_shown(where))));
}

bool fzn_conversation_view::sending_on() const { return m_sending_on->running(); }

bool fzn_conversation_view::working() const { return m_work->running() || m_sending->running(); }

void fzn_conversation_view::stop()
{
	m_work->cancel();
	m_sending->cancel();
}

/* THE OPEN CONVERSATION'S KEY, as a search's hit has it (sec 1294): a group's
 * id, or this user's root XOR the contact's. Empty where the node does not say
 * them. */
QByteArray fzn_conversation_view::conversation_key()
{
	QByteArray key = typing_key();
	uint8_t host[32], user[32];

	if (key.size() != 32 || m_typing_group)
		return key;
	if (fzn_rpc_identity(&m_rpc->c, host, user) != FZN_RPC_OK)
		return QByteArray();
	for (int i = 0; i < 32; i++)
		key[i] = (char)((uint8_t)key.at(i) ^ user[i]);
	return key;
}

void fzn_conversation_view::find_open()
{
	if (m_contact.isEmpty())
		return;
	const QByteArray key = conversation_key();

	if (key.size() != 32) {
		m_notice->say(tr("This conversation cannot be searched now: %1").arg(failed_words(m_rpc)));
		return;
	}
	close_pages();
	m_find_open->hide();
	m_find->open(key);
}

/* How far back a search hit is looked for: 256 pages of 200 lines. */
#define FZN_SHOW_LINE_PAGES 256u

/* THE LINES' PLACE IS ONE: whatever page stands there gives way to the next. */
void fzn_conversation_view::close_pages()
{
	if (m_find->opened())
		m_find->close_it();
	m_line_people->close_it();
	m_poll->close_it();
	m_poll_ask->close_it();
	m_meet_pick->close_it();
	m_meet_ask->close_it();
	m_send_on->close_it();
	close_picture_edit();
	close_space();
}

void fzn_conversation_view::show_space()
{
	const QByteArray key = typing_key();

	if (key.size() != 32) {
		m_notice->say(tr("The node did not say whose conversation this is."));
		return;
	}
	close_pages();
	m_lines->hide();
	m_space->show();
	m_space->open_only(key, m_contact);
	m_space->setFocus();
}

void fzn_conversation_view::close_space()
{
	if (m_space->isHidden())
		return;
	m_space->hide();
	m_lines->show();
	m_lines->setFocus();
	/* ASKED AGAIN what is here: some of it may have been let go of. A picture drawn already
	 * stands until the conversation is next opened. */
	m_pictures->here.clear();
	draw_pictures();
}

/* THE POLL THAT IS OPEN, as it stands by what is held: closed where its line is gone. */
void fzn_conversation_view::read_poll(const about_lines &about)
{
	fzn_poll_shown p;

	if (!m_poll->opened())
		return;
	for (const fzn_rpc_group_line_t &h : m_held->lines)
		if (id_of(&h.line) == m_poll->id() && poll_as_it_stands(&h.line, about, &p)) {
			m_poll->read(p);
			return;
		}
	m_poll->close_it();
}

bool fzn_conversation_view::open_poll(const QByteArray &id)
{
	about_lines about;
	fzn_poll_shown p;

	gather_held(m_held->lines, m_contact.startsWith(QLatin1Char('@')), m_typing_names, &about);
	for (const fzn_rpc_group_line_t &h : m_held->lines)
		if (id_of(&h.line) == id && poll_as_it_stands(&h.line, about, &p)) {
			close_pages();
			m_poll->open(id, p);
			return true;
		}
	return false;
}

/* A VOTE AND AN END GO AT ONCE: a time chosen for the next line is not for them. */
bool fzn_conversation_view::vote(const QByteArray &id, uint32_t choices)
{
	char text[FZN_MESSAGE_TEXT_MAX + 1u];
	size_t n;

	if (id.size() != (int)FZN_MESSAGE_ID_LEN
	    || !(n = fzn_message_vote_write((const uint8_t *)id.constData(), choices, text, sizeof text)) || !same_person()
	    || !send_line(QByteArray(text, (int)n)))
		return false;
	refresh();
	return true;
}

/* WHICH LINE IS PINNED, sec 2277, asked with the lines: it may be from long before any held.
 * A node from before it says nothing, and is asked no more. */
void fzn_conversation_view::pin_now()
{
	static fzn_rpc_pinned_t p;
	const QByteArray who = open_who();

	if (m_contact.isEmpty() || who.isEmpty() || !m_can_pin) {
		m_pin->show_pin(QByteArray(), QString());
		return;
	}
	const int rc = fzn_rpc_pinned_line(&m_rpc->c, who.constData(), (size_t)who.size(), &p);
	if (rc == FZN_RPC_ERR_UNKNOWN_MSG_TYPE)
		m_can_pin = false;
	if (rc != FZN_RPC_OK || !p.is) {
		m_pin->show_pin(QByteArray(), QString());
		return;
	}
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t at = 0;
	if (!fzn_message_reply_parse(p.text, p.text_len, id, &at))
		at = 0;
	/* NO WORDS of somebody blocked come, sec 2297, nor is it told apart from one not come yet. */
	m_pin->show_pin(QByteArray((const char *)p.id, (int)sizeof p.id),
	                p.text_len                  ? fzn_line_brief(p.text + at, p.text_len - at, m_hidden_file_words)
	                : m_blocked->rows().isEmpty() ? tr("a line whose words have not come yet")
	                                              : tr("a line not shown here"));
	memset(&p, 0, sizeof p);
}

bool fzn_conversation_view::pin(const QByteArray &id)
{
	char text[64];
	const size_t n = id.isEmpty() || id.size() == (int)FZN_MESSAGE_ID_LEN
	                         ? fzn_message_pin_write(id.isEmpty() ? nullptr : (const uint8_t *)id.constData(), text, sizeof text)
	                         : 0u;

	if (!n || !same_person() || !send_line(QByteArray(text, (int)n)))
		return false;
	refresh();
	return true;
}

/* ASKED FIRST: it goes from the top of everybody's conversation. */
void fzn_conversation_view::ask_unpin()
{
	const QByteArray in = open_who(), id = m_pin->id();

	m_notice->offer(tr("Unpin the line at the top, for everybody here?"), tr("Unpin"), [this, in, id]() {
		if (in == open_who() && id == m_pin->id())
			(void)pin(QByteArray());
	});
}

QString fzn_conversation_view::pinned() const { return m_pin->said(); }

bool fzn_conversation_view::end_poll(const QByteArray &id)
{
	char text[FZN_MESSAGE_TEXT_MAX + 1u];
	size_t n;

	if (id.size() != (int)FZN_MESSAGE_ID_LEN
	    || !(n = fzn_message_poll_end_write((const uint8_t *)id.constData(), text, sizeof text)) || !same_person()
	    || !send_line(QByteArray(text, (int)n)))
		return false;
	refresh();
	return true;
}

bool fzn_conversation_view::ask_poll(const QByteArray &text)
{
	if (!same_person() || !send_line(text))
		return false;
	refresh();
	return true;
}

void fzn_conversation_view::write_poll()
{
	if (m_contact.isEmpty())
		return;
	close_pages();
	m_poll_ask->open();
}

void fzn_conversation_view::write_introduction()
{
	QVector<QPair<QString, QByteArray>> others;

	if (m_contact.isEmpty() || m_contact.startsWith(QLatin1Char('@')))
		return;
	/* ONLY WHOM THEIR DEVICES WOULD HEAR IT FROM, sec 2297: one asked who has not answered has this
	 * user for no contact, and would drop whoever asks through them. */
	QSet<QByteArray> waiting;
	fzn_rpc_contact_asked_list_resp_t asked;
	memset(&asked, 0, sizeof asked);
	if (fzn_rpc_contact_asked_list(&m_rpc->c, &asked) == FZN_RPC_OK)
		for (size_t i = 0; i < asked.count; i++)
			waiting << QByteArray((const char *)asked.entries[i].root_pubkey, 32);
	fzn_rpc_contact_asked_list_release(&asked);
	const QVector<fzn_send_place> places = send_places();
	/* A NAME TWO OF THEM SHARE would be one of the two. */
	for (const fzn_send_place &p : places) {
		const auto by_it = std::count_if(places.begin(), places.end(), [&p](const fzn_send_place &o) { return o.name == p.name; });

		if (!p.name.startsWith(QLatin1Char('@')) && by_it == 1 && !waiting.contains(p.key))
			others << qMakePair(p.name, p.key);
	}
	close_pages();
	m_meet_pick->open(fzn_conversation_name(m_contact), others);
}

/* A LINE OF THEIRS, to this user alone, that says who somebody is. */
bool fzn_conversation_view::may_meet(const QListWidgetItem *item) const
{
	return item && item->data(ROLE_PERSON).toBool() && item->data(ROLE_IN).toBool() && !m_contact.startsWith(QLatin1Char('@'))
	       && item->data(ROLE_ID).toByteArray().size() == (int)FZN_MESSAGE_ID_LEN;
}

fzn_conversation_view::met fzn_conversation_view::met_already(const QByteArray &who)
{
	fzn_rpc_contact_asked_list_resp_t asked;
	fzn_rpc_peer_list_resp_t peers;
	met out = MET_NOT;

	memset(&asked, 0, sizeof asked);
	memset(&peers, 0, sizeof peers);
	if (fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
		for (size_t i = 0; i < peers.count; i++)
			if (peers.entries[i].state == FZN_RPC_CONTACT_ACTIVE && !memcmp(peers.entries[i].root_pubkey, who.constData(), 32))
				out = MET_CONTACT;
	fzn_rpc_peer_list_release(&peers);
	if (out == MET_CONTACT && fzn_rpc_contact_asked_list(&m_rpc->c, &asked) == FZN_RPC_OK)
		for (size_t i = 0; i < asked.count; i++)
			/* ONE THAT RAN OUT UNANSWERED may be asked afresh. */
			if (!memcmp(asked.entries[i].root_pubkey, who.constData(), 32))
				out = asked.entries[i].expires_at < (m_now ? m_now : (quint64)time(NULL)) ? MET_NOT : MET_ASKED;
	fzn_rpc_contact_asked_list_release(&asked);
	return out;
}

bool fzn_conversation_view::open_meet(const QByteArray &id)
{
	for (int i = 0; i < m_lines->count(); i++) {
		const QListWidgetItem *item = m_lines->item(i);
		const QByteArray raw = item->data(ROLE_RAW).toByteArray();
		QByteArray who;

		if (item->data(ROLE_ID).toByteArray() != id || !may_meet(item))
			continue;
		const QString name = fzn_person_introduced(raw.constData(), (size_t)raw.size(), &who);
		close_pages();
		m_notice->clear(); /* "Answer this line", of a line the page is over */
		m_meet_ask->open(id, who, fzn_conversation_name(m_contact), name, m_faces->my_name());
		return true;
	}
	return false;
}

bool fzn_conversation_view::find_writer(const QByteArray &writer, const QByteArray &known, written_by *out)
{
	const QByteArray group = open_who().mid(1);
	fzn_rpc_group_show_resp_t show;
	fzn_rpc_peer_list_resp_t peers;
	QSet<QByteArray> called; /* whoever is called that */

	*out = written_by();
	memset(&show, 0, sizeof show);
	if (fzn_rpc_group_show(&m_rpc->c, group.constData(), (size_t)group.size(), &show) != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		free(show.members);
		return false;
	}
	out->group = QByteArray((const char *)show.chat_id, 32);
	for (size_t i = 0; i < show.member_count; i++) {
		const fzn_rpc_group_member_entry_t *m = &show.members[i];
		const QByteArray key((const char *)m->root_pubkey, 32);

		if (!known.isEmpty()  ? key == known
		    : m->name_len ? QByteArray(m->name, (int)m->name_len) == writer
		                  : key.left(8).toHex() == writer) {
			called << key;
			out->key = key;
			out->contact = m->name_len != 0;
		}
	}
	free(show.members);
	if ((!out->key.isEmpty() && !out->contact) || !known.isEmpty())
		return true;
	/* WHO LEFT THE GROUP is a contact still, where they were one. */
	memset(&peers, 0, sizeof peers);
	if (fzn_rpc_peer_list(&m_rpc->c, &peers) == FZN_RPC_OK)
		for (size_t i = 0; i < peers.count; i++)
			if (QByteArray(peers.entries[i].name, (int)peers.entries[i].name_len) == writer) {
				called << QByteArray((const char *)peers.entries[i].root_pubkey, 32);
				out->key = QByteArray((const char *)peers.entries[i].root_pubkey, 32);
				out->contact = true;
			}
	fzn_rpc_peer_list_release(&peers);
	/* TWO OF ONE NAME, which two contacts may have (sec 893): a line from a node of before sec 2411
	 * says the name alone, and the first of them was blocked, whoever had written it. */
	if (called.size() > 1) {
		m_notice->say(tr("You have %n contacts called %1, and a line says no more than that. Give each a name of their own under "
		                 "Contacts, then try again.", nullptr, (int)called.size()).arg(QString::fromUtf8(writer)));
		return false;
	}
	return true;
}

/* ASKED FIRST, beside the line, and what it does said: of a contact, that they are one no longer. */
bool fzn_conversation_view::ask_block(const QByteArray &writer, const QByteArray &key, const QString &said)
{
	const QByteArray in = open_who();
	written_by by;

	/* THEIR KEY SAID WITH THE LINE, sec 2411, is who they are, in the group still or not. */
	if (!key.isEmpty()) {
		by.key = key;
		by.contact = !by_digits(writer);
	} else if (!find_writer(writer, key, &by)) {
		return false;
	}
	if (by.key.isEmpty()) {
		m_notice->say(tr("%1 is not in this group any more, and is no contact of yours: nothing here says who they are, so they "
		                 "cannot be blocked.").arg(fzn_own_way(said)));
		return false;
	}
	m_notice->offer(by.contact
	                        ? tr("Block %1? They are no longer a contact, nothing they ask will reach you, their lines here are not "
	                             "shown, and they are not told.").arg(fzn_own_way(said))
	                        : tr("Block %1? Nothing they ask will reach you, their lines here are not shown, and they are not told.").arg(fzn_own_way(said)),
	                tr("Block"), [this, by, said, in]() {
		                if (in == open_who())
			                (void)block_writer(by.key, said, true);
	                });
	return true;
}

bool fzn_conversation_view::block_writer(const QByteArray &key, const QString &said, bool on)
{
	QString why;

	if (fzn_rpc_block(&m_rpc->c, (const uint8_t *)key.constData(), on ? 1 : 0) != FZN_RPC_OK)
		why = failed_words(m_rpc);
	else
		refresh();
	m_notice->say(fzn_blocked_people::done(on, said, why));
	return why.isEmpty();
}

bool fzn_conversation_view::open_member_ask(const QByteArray &writer, const QByteArray &key, const QString &said)
{
	written_by by;

	if (!find_writer(writer, key, &by))
		return false;
	if (by.key.isEmpty()) {
		m_notice->say(tr("%1 is not in this group any more, so they cannot be asked from here.").arg(fzn_own_way(said)));
		return false;
	}
	close_pages();
	m_notice->clear(); /* "Answer this line", of a line the page is over */
	m_member_group = by.group;
	m_meet_ask->open_member(by.key, m_contact.mid(1), said, m_faces->called_by(by.key), m_faces->my_name());
	return true;
}

QString fzn_conversation_view::meet(const QByteArray &line, const QByteArray &who, const QString &name, const QString &self)
{
	const QByteArray by = typing_key(), local = name.toUtf8(), mine = self.toUtf8();

	/* A MEMBER OF THE GROUP, sec 2336, asked as the group's own page asks. */
	if (line.isEmpty() && m_member_group.size() == 32 && who.size() == 32) {
		if (fzn_rpc_member_ask(&m_rpc->c, (const uint8_t *)m_member_group.constData(), (const uint8_t *)who.constData(), local.constData(),
		                       (size_t)local.size(), mine.constData(), (size_t)mine.size())
		    != FZN_RPC_OK)
			return failed_words(m_rpc);
		refresh();
		m_notice->say(tr("Asked %1 to be a contact; they answer from their requests.").arg(fzn_own_way(name)), true);
		return QString();
	}
	if (by.size() != 32 || line.size() != (int)FZN_MESSAGE_ID_LEN || who.size() != 32)
		return tr("this conversation is not open any more");
	if (fzn_rpc_meet_ask(&m_rpc->c, (const uint8_t *)by.constData(), (const uint8_t *)line.constData(), (const uint8_t *)who.constData(),
	                     local.constData(), (size_t)local.size(), mine.constData(), (size_t)mine.size())
	    != FZN_RPC_OK)
		return failed_words(m_rpc);
	m_notice->say(tr("Asked %1 to be a contact; they answer from their requests.").arg(fzn_own_way(name)), true);
	return QString();
}

/* WHO HAS READ A LINE AND WHO REACTED, sec 2157, in the lines' place. */
bool fzn_conversation_view::show_people(int row, const QByteArray &id)
{
	const QByteArray who = open_who();
	const uint32_t now = m_now ? m_now : (uint32_t)time(NULL);
	const QString words = brief_of(m_lines->item(row)).simplified();
	fzn_rpc_line_people_t p;

	if (fzn_rpc_line_people(&m_rpc->c, who.constData(), (size_t)who.size(), (const uint8_t *)id.constData(), &p)
	    != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	close_pages();
	m_people_of = id;
	m_line_people->open(words.size() > 80 ? words.left(80) + QStringLiteral("...") : words, p,
	                    [now](uint64_t at) { return when_words(now, at); });
	fzn_rpc_line_people_release(&p);
	return true;
}

bool fzn_conversation_view::show_line(const QByteArray &id, const QString &looked_for)
{
	if (m_contact.isEmpty() || id.isEmpty())
		return false;
	m_line_people->close_it();
	m_poll->close_it();
	m_poll_ask->close_it();
	m_meet_pick->close_it();
	m_meet_ask->close_it();
	m_bubbles->found = id;
	m_bubbles->looked_for = looked_for;
	m_lines->viewport()->update();
	for (unsigned page = 0;; page++) {
		for (int i = 0; i < m_lines->count(); i++)
			if (m_lines->item(i)->data(ROLE_ID).toByteArray() == id) {
				m_lines->setCurrentRow(i);
				m_lines->scrollToItem(m_lines->item(i), QAbstractItemView::PositionAtCenter);
				/* NOT FOLLOWING THE END: a refresh keeps the line where it
				 * is shown, the reader having been brought to it. */
				m_follow = m_lines->verticalScrollBar()->value() >= m_lines->verticalScrollBar()->maximum();
				return true;
			}
		if (!m_older->isEnabled() || page + 1u >= FZN_SHOW_LINE_PAGES || !show_older())
			break;
	}
	m_notice->say(tr("That line is no longer in this conversation."), true);
	return false;
}

/* THE NEXT PAGE BACK, ALONE, sec 2006: asked from where the oldest held
 * ended and put above the lines shown, each row of these alone made; a row
 * shown already changes only where an older line now says something of it
 * -- the line a reply quotes, now held. The reader's place stays where it
 * was. It asked a page more of every line and drew them all again. */
bool fzn_conversation_view::show_older()
{
	if (m_contact.isEmpty() || m_held->of != m_contact)
		return false;
	if (!m_held->more)
		return true;
	const uint32_t now = m_now ? m_now : (uint32_t)time(NULL);
	const bool group = m_contact.startsWith(QLatin1Char('@'));
	fzn_rpc_lines_place_t place = m_held->place;
	QVector<fzn_rpc_group_line_t> page;
	int more = 0;

	if (!ask_page(&place, &page, &more)) {
		m_notice->say(failed_words(m_rpc), true);
		return false;
	}
	QListWidgetItem *top = m_lines->itemAt(4, 4);
	const int had = m_held->lines.size();
	QSet<QByteArray> new_ids;
	for (const fzn_rpc_group_line_t &h : page)
		new_ids.insert(id_of(&h.line));
	about_lines about, until;
	gather_held(m_held->lines, group, m_typing_names, &until);
	m_held->lines += page;
	m_held->place = place;
	m_held->more = more != 0;
	read_heard(had);
	uint8_t quoted[FZN_MESSAGE_ID_LEN];
	size_t at = 0;

	about.hidden = m_hidden_file_words;
	about.kept = m_lines_kept;
	about.heard = m_lines_heard;
	about.says_heard = m_says_heard;
	about.late = m_later->late();
	about.now_ms = m_later->now_ms();
	gather_held(m_held->lines, group, m_typing_names, &about);
	/* THE ROWS SHOWN ALREADY that quote a line of this page, or name one,
	 * said again: theirs was "a line not shown". THEM ALONE looked for, sec
	 * 2154: every row looked for among every line was a page at the cost of
	 * the square of what is held. */
	QHash<QByteArray, int> answers;
	for (int i = 0; i < had; i++) {
		const fzn_rpc_inbox_entry_t *l = &m_held->lines[i].line;

		if (fzn_message_reply_parse(l->text, l->text_len, quoted, &at)
		    && new_ids.contains(QByteArray((const char *)quoted, (int)sizeof quoted)))
			answers.insert(id_of(l), i);
		/* OR WRITTEN BY ONE WHOSE NAME another has too, who wrote in this page. */
		else if (told_apart(l, QString(), about) != told_apart(l, QString(), until))
			answers.insert(id_of(l), i);
	}
	for (int r = 0; !answers.isEmpty() && r < m_lines->count(); r++) {
		QListWidgetItem *item = m_lines->item(r);
		const auto one = answers.constFind(item->data(ROLE_ID).toByteArray());

		if (one == answers.constEnd())
			continue;
		QListWidgetItem *again = line_item(m_held->lines[*one], about, now);
		item->setText(again->text());
		for (const int role : { ROLE_BODY, ROLE_ROW_WORDS, ROLE_BODY_WORDS, ROLE_ROW_SAYS, ROLE_WRITER_SAID })
			item->setData(role, again->data(role));
		delete again;
	}
	/* THE PAGE'S ROWS, oldest at the top, above what is shown. */
	const int before = m_lines->count();
	int row = 0;
	for (int i = m_held->lines.size(); i-- > had;) {
		const fzn_rpc_inbox_entry_t *l = &m_held->lines[i].line;

		if (fzn_message_folded(l->text, l->text_len))
			continue;
		m_lines->insertItem(row++, line_item(m_held->lines[i], about, now));
	}
	/* ITS CALLS, rung between its oldest line and the first shown. */
	merge_calls_between(row, now);
	find_unread(false);
	say_days(now, m_lines->count() - before + 1);
	m_older->setEnabled(m_held->more);
	if (top)
		m_lines->scrollToItem(top, QAbstractItemView::PositionAtTop);
	draw_stickers();
	draw_pictures();
	show_ticks();
	return true;
}

bool fzn_conversation_view::send_file(const QString &path) { return send_file_to(m_contact, path); }

bool fzn_conversation_view::send_text_to(const QString &conversation, const QString &text)
{
	if (conversation == m_contact)
		return same_person() && send_words(text, false) && refresh();
	const QList<QByteArray> pieces = fzn_line_pieces(text.toUtf8());
	for (int i = 0; i < pieces.size(); i++) {
		if (i)
			QThread::msleep(2); /* as send_words has it */
		if (!send_line_to(conversation, pieces[i]))
			return false;
	}
	return !pieces.isEmpty();
}

QString fzn_conversation_view::current_conversation() const { return m_contact; }

bool fzn_conversation_view::current_is_group() const { return m_contact.startsWith(QLatin1Char('@')); }

bool fzn_conversation_view::save_file(const QByteArray &ref, const QString &where)
{
	fzn_rpc_blob_status_resp_t st;
	fzn_rpc_blob_fetch_resp_t out;

	/* ROOT, KEY AND SIZE at least: 72 bytes, then its name. */
	if (ref.size() < 72 || where.isEmpty())
		return false;
	memset(&st, 0, sizeof st);
	if (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) == FZN_RPC_OK && st.known
	    && st.complete)
		return save_ref(ref, where);
	if (fzn_rpc_blob_fetch_ref(&m_rpc->c, (const uint8_t *)ref.constData(), (const uint8_t *)ref.constData() + 32,
	                           file_size(ref), &out)
	    != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	bool held = false;
	for (const pending_save &p : m_pending)
		held = held || (p.ref == ref && !p.how);
	if (!held)
		m_pending.append({ ref, where, QDateTime::currentSecsSinceEpoch(), 0 });
	const QString said = tr("Asked for the file, said to be %1. It is saved to %2 when it arrives.")
	                             .arg(fzn_size_words(file_size(ref)), fzn_own_way(fzn_picked_shown(where)));
	m_notice->say(said);
	follow(ref, where, said);
	return true;
}

/* A FILE OPENED OR SHARED BY ANOTHER PROGRAM, sec 1991: a copy written in
 * this view's own folder -- now where it is here whole, otherwise asked for
 * and written when it lands, as a save is -- and handed to the host. */
bool fzn_conversation_view::open_file(const QByteArray &ref, int how)
{
	fzn_rpc_blob_status_resp_t st;
	fzn_rpc_blob_fetch_resp_t out;

	if (ref.size() < 72 || (how != FZN_OPEN_VIEW && how != FZN_OPEN_SHARE) || !fzn_can_open_file(how))
		return false;
	const QString name = QString::fromUtf8(ref.mid(72));
	/* REFUSED BY ITS NAME BEFORE IT IS ASKED FOR, sec 2038: not waited for
	 * only to be refused when it lands. */
	if (how == FZN_OPEN_VIEW && refused_open(ref, QString()))
		return false;
	if (!m_copies)
		m_copies = new QTemporaryDir(fzn_staged_template("open"));
	const QString where = fzn_open_copy_path(*m_copies, ref.left(32), name);
	if (where.isEmpty()) {
		m_notice->say(tr("%1 could not be opened: no room for a copy of it here.").arg(fzn_own_way(name)), true);
		return false;
	}
	memset(&st, 0, sizeof st);
	if (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) == FZN_RPC_OK && st.known
	    && st.complete)
		return save_ref(ref, where, how);
	if (fzn_rpc_blob_fetch_ref(&m_rpc->c, (const uint8_t *)ref.constData(), (const uint8_t *)ref.constData() + 32,
	                           file_size(ref), &out)
	    != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	bool held = false;
	for (pending_save &p : m_pending)
		if (p.ref == ref && p.how) {
			p.how = how; /* the newest ask is what is done */
			held = true;
		}
	if (!held)
		m_pending.append({ ref, where, QDateTime::currentSecsSinceEpoch(), how });
	m_notice->say((how == FZN_OPEN_SHARE ? tr("Asked for %1, said to be %2. It is shared when it arrives.")
	                                     : tr("Asked for %1, said to be %2. It is opened when it arrives."))
	                      .arg(fzn_own_way(name), fzn_size_words(file_size(ref))));
	return true;
}

bool fzn_conversation_view::export_to(const QString &path)
{
	QString said;
	const bool written = fzn_conversation_export(m_rpc, this, m_contact, open_who(), path, &said);

	if (!said.isEmpty())
		m_notice->say(said, !written);
	return written;
}

/* A FILE THAT OPENING WOULD RUN, sec 2038: not handed to any opener, the
 * host's or the desktop's; why said, and Save offered in its place. A copy
 * written for it is removed, so nothing else finds it to open. */
bool fzn_conversation_view::refused_open(const QByteArray &ref, const QString &path)
{
	const QString name = QString::fromUtf8(ref.mid(72));
	const QString runs = fzn_open_runs(path, name);
	if (runs.isEmpty())
		return false;
	if (!path.isEmpty())
		QFile::remove(path);
	m_notice->told(fzn_open_refused_words(name, runs));
	m_notice->offer(fzn_open_refused_words(name, runs), tr("Save the file"), [this, ref, name]() {
		const QString to = QFileDialog::getSaveFileName(this, tr("Save the file"), name);
		if (!to.isEmpty())
			(void)save_file(ref, to);
	});
	return true;
}

/* THE COPY HANDED ON, and what came of it said -- for Open, not where
 * opening it would run it (sec 2038). */
void fzn_conversation_view::hand_on(const QByteArray &ref, int how, const QString &path)
{
	const QString name = QString::fromUtf8(ref.mid(72));
	if (how == FZN_OPEN_VIEW && refused_open(ref, path))
		return;
	if (fzn_open_file(how, path, name))
		m_notice->say(how == FZN_OPEN_SHARE ? tr("%1 handed on to share.").arg(fzn_own_way(name)) : tr("Opened %1.").arg(fzn_own_way(name)));
	else
		m_notice->say(how == FZN_OPEN_SHARE ? tr("Nothing here took %1 to share.").arg(fzn_own_way(name))
		                                    : tr("Nothing here opens %1; save it instead.").arg(fzn_own_way(name)),
		              true);
}

/* WHOSE THE NAME IS NOW: the one open by the key it was opened by. */
QByteArray fzn_conversation_view::whose(const QString &conversation)
{
	return conversation == m_contact ? typing_key() : key_named(conversation);
}

/* A FILE CHOSEN FOR SOMEBODY, sent now or after others: whom is settled as it is chosen. */
void fzn_conversation_view::mean(const QString &conversation, const QByteArray &key, const QStringList &paths)
{
	/* AND WHEN IT GOES, sec 2186, where that was chosen for the conversation open. */
	const bool later = m_later_at && conversation == m_contact && !paths.isEmpty();

	for (const QString &p : paths) {
		m_meant.insert(p, qMakePair(conversation, key));
		m_tries.insert(qMakePair(conversation, p));
		m_due.insert(p, later ? m_later_at++ : 0);
		m_damaged_told.remove(p);
		/* CHOSEN ANEW, without the words of a time before that it did not go. */
		m_captions.remove(caption_place(conversation, p));
	}
	if (later && m_later_id.isEmpty())
		later_let_go(false);
}

/* THE CONVERSATION TAKEN BY VALUE, copied as the call is made: a reference to m_contact followed the
 * view, and a notification clicked while the file dialog was open sent the file to the conversation
 * it opened (fuzzypickles, 20261223T2027Z). */
bool fzn_conversation_view::send_file_to(QString conversation, const QString &path)
{
	/* SEVERAL AT ONCE where none is named (fuzzypickles' media walk, item 8):
	 * six pictures by the button were six rounds of the dialog. */
	if (path.isEmpty()) {
		/* WHOM IS SETTLED BEFORE THE DIALOG, which may stand open for long. */
		const QByteArray key = whose(conversation);
		QStringList paths = picked_files();

		paths.removeAll(QString());
		mean(conversation, key, paths);
		return begin_files(conversation, paths);
	}
	mean(conversation, whose(conversation), { path });
	return send_one_file(conversation, path);
}

/* ONE FILE SENT to whom it was chosen for, `m_meant`. */
bool fzn_conversation_view::send_one_file(const QString &conversation, const QString &path)
{
	const QString from = path;
	if (conversation.isEmpty())
		return false;
	if (m_sending->running()) {
		m_notice->say(tr("A file is being sent; wait for it, or stop it."));
		return false;
	}
	if (conversation == m_contact && !same_person())
		return false;
	/* A DAMAGED PICTURE IS SAID BEFORE IT GOES, sec 1999: a JPEG cut short
	 * was sent, drawn smaller over its grey, and nobody knew why it was half
	 * a picture. Sent all the same where the person says so, and the files
	 * after it then. */
	if (from != m_damaged_sent && !m_damaged_told.remove(from) && fzn_picture_file_damaged(from)) {
		/* ONE OF SEVERAL IS PASSED BY, sec 2420, and asked of with what came of them all: those
		 * after it waited for the person's word, and a line closed on it let go of them unsaid. */
		if (m_from_batch && m_batch.total > 1) {
			m_damaged_told.insert(from);
			sent_one(conversation, from, qtkit_picked_name(from), tr("it is damaged, part of the picture is missing"), QString(), true);
			return true;
		}
		m_notice->offer(tr("%1 is damaged: part of the picture is missing.").arg(fzn_own_way(qtkit_picked_name(from))),
		                tr("Send it anyway"), [this, conversation, from]() {
			                m_damaged_sent = from;
			                (void)send_one_file(conversation, from);
		                });
		return false;
	}
	m_damaged_sent.clear();
	/* SENT WHILE THE PERSON GOES ON, sec 1710: a picked content:// file's
	 * copy staged a chunk a step (sec 1524), taken into the node's queue
	 * and asked after (secs 1707, 1709), then the line that carries it.
	 * THE NAME SENT is the file's own, which the reference refuses if it
	 * could be taken for a path (sec 794) -- a picked one's as its
	 * provider names it. */
	struct send {
		QString conversation, from;
		QByteArray to, key, name, reply_to, words;
		bool group = false, batch = false; /* one of several, sec 2036 */
		qint64 due = 0; /* when it goes, 0 at once, sec 2186 */
		std::unique_ptr<fzn_file_add_steps> taking;
	};
	auto st = std::make_shared<send>();
	st->conversation = conversation;
	st->from = from;
	st->batch = m_from_batch;
	st->words = m_captions.value(caption_place(conversation, from)).first;
	st->group = conversation.startsWith(QLatin1Char('@'));
	/* BY THEIR KEY, asked for once the file is taken in, which may be minutes. */
	const QPair<QString, QByteArray> meant = m_meant.value(from);
	st->due = meant.first == conversation ? m_due.value(from) : 0;
	st->key = meant.first == conversation ? meant.second : QByteArray();
	st->to = fzn_gui_who(st->key, false, st->group ? conversation.mid(1) : conversation);
	st->name = fzn_attachment_name(qtkit_picked_name(from), (int)FZN_ATTACHMENT_NAME_MAX).toUtf8();
	/* SENT IN REPLY while a reply is under way (sec 1510), as a line is:
	 * the open conversation's reply alone, as it stood when sent. */
	if (conversation == m_contact && (st->key.isEmpty() || st->key == typing_key())
	    && m_reply_to.size() == (int)FZN_MESSAGE_ID_LEN)
		st->reply_to = m_reply_to;
	st->taking.reset(new fzn_file_add_steps(&m_rpc->c, from, "send", true));
	m_sending->start(
	        [this, st]() {
		        const int next = st->taking->step();
		        if (next != FZN_WORK_DONE) {
			        /* A FAILURE BEFORE IN THE BATCH STAYS SAID beside the
			         * next one's progress (sec 2036). */
			        if (!st->taking->said().isEmpty())
				        m_notice->offer(m_batch.failed.isEmpty()
				                                ? st->taking->said()
				                                : tr("%1 (%2)").arg(st->taking->said(), m_batch.failed.join(QLatin1String("; "))),
				                        tr("Stop sending"), [this]() { m_sending->cancel(); });
			        return next;
		        }
		        if (!st->taking->ok()) {
			        sent_one(st->conversation, st->from, QString::fromUtf8(st->name), st->taking->why(), QString(), st->batch);
			        return (int)FZN_WORK_DONE;
		        }
		        const fzn_rpc_blob_add_resp_t &stored = st->taking->added();
		        const bool replying = !st->reply_to.isEmpty();
		        fzn_rpc_send_later(&m_rpc->c, (uint64_t)st->due);
		        const int rc = fzn_rpc_message_attach_words(&m_rpc->c, st->to.constData(), (size_t)st->to.size(),
		                                                    st->group ? 1 : 0, stored.root, st->name.constData(),
		                                                    (size_t)st->name.size(), st->words.constData(),
		                                                    (size_t)st->words.size(),
		                                                    replying ? (const uint8_t *)st->reply_to.constData() : nullptr);
		        fzn_rpc_send_later(&m_rpc->c, 0);
		        if (rc != FZN_RPC_OK) {
			        sent_one(st->conversation, st->from, QString::fromUtf8(st->name),
			                 fzn_gui_by_name(failed_words(m_rpc), st->key, fzn_conversation_name(st->conversation)), QString(),
			                 st->batch);
			        return (int)FZN_WORK_DONE;
		        }
		        const bool open_here = st->conversation == m_contact;
		        if (replying && open_here && m_reply_to == st->reply_to)
			        reply_to(QByteArray());
		        if (open_here)
			        refresh();
		        const QString made = st->taking->made();
		        sent_one(st->conversation, st->from, QString::fromUtf8(st->name), QString(),
		                 st->due ? tr("%1, %2, goes %3.")
		                                   .arg(fzn_own_way(QString::fromUtf8(st->name)), fzn_size_words(stored.byte_len),
		                                        fzn_due_words(st->due, m_later->now_ms()))
		                 : made.isEmpty() ? tr("Sent %1, %2.").arg(fzn_own_way(QString::fromUtf8(st->name)), fzn_size_words(stored.byte_len))
		                                : tr("Sent %1, %2, %3.")
		                                          .arg(fzn_own_way(QString::fromUtf8(st->name)), fzn_size_words(stored.byte_len), made),
		                 st->batch);
		        return (int)FZN_WORK_DONE;
	        },
	        [this, st]() {
		        st->taking->cancel();
		        m_to_send.clear();
		        m_batch = sending_batch();
		        /* WHAT THIS VIEW MADE, stopped, is not lost with the stop
		         * (sec 2036): offered again, as a failed one is. */
		        const QString stopped = tr("Stopped sending %1.").arg(fzn_own_way(QString::fromUtf8(st->name)));
		        if (put_back(st->conversation, st->from, stopped))
			        return;
		        if (m_kept.contains(st->from) || !st->words.isEmpty())
			        offer_again(st->conversation, stopped, { st->from });
		        else
			        m_notice->say(stopped);
	        });
	return true;
}

QStringList fzn_conversation_view::lines() const
{
	QStringList out;
	for (int i = 0; i < m_lines->count(); i++)
		out << m_lines->item(i)->text();
	return out;
}

QString fzn_conversation_view::text() const { return m_text->text(); }

QString fzn_conversation_view::status() const { return m_notice->text(); }

QString fzn_conversation_view::offered() const { return m_notice->action(); }

bool fzn_conversation_view::take_offer() { return m_notice->act(); }

QString fzn_conversation_view::offered_second() const { return m_notice->second_action(); }

bool fzn_conversation_view::take_second_offer() { return m_notice->act_second(); }

/* EACH STICKER LINE DRAWN, as the picker draws one: the thumbnail the
 * node renders, where Qt reads it. What the node drew is kept for the
 * view's life -- a null icon for Lottie or art Qt cannot read, said in
 * words -- and one the node could not draw is asked again at the next
 * refresh, since its pack may still be arriving. */
/* THE CHOSEN LINE'S STICKER PLAYED, sec 1300, where its art is a Lottie
 * one this build draws; any other line chosen, or none, stops it on its
 * still. */
static QByteArray sticker_key(const QListWidgetItem *item)
{
	return item ? item->data(ROLE_STICKER).toByteArray() + '\n' + item->data(ROLE_STICKER_TEXT).toString().toUtf8()
	            : QByteArray();
}

void fzn_conversation_view::play(QListWidgetItem *item)
{
	const QByteArray key = sticker_key(item);

	if (m_playing && m_playing != item)
		rest();
	if (!item || !m_art->lottie.contains(key) || m_playing == item)
		return;
	m_playing = item;
	m_playing_key = key;
	m_art->playing_for.start();
	m_play->start();
}

/* THE SAME LINE CHOSEN AGAIN BY A REFRESH, sec 2209, `item` drawn in its place: what
 * played goes on from where it was, and what has played out does not begin again. One whose
 * art came only now plays. */
void fzn_conversation_view::play_on(QListWidgetItem *item)
{
	if (!item || sticker_key(item) != m_playing_key)
		play(item);
	else if (m_play->isActive())
		m_playing = item;
}

/* THE PLAYED STICKER BACK ON ITS STILL, the timer stopped. */
void fzn_conversation_view::rest()
{
	m_play->stop();
	if (m_playing) {
		auto still = m_art->drawn.constFind(m_playing_key);
		if (still != m_art->drawn.constEnd() && !still.value().isNull())
			m_playing->setIcon(still.value());
	}
	m_playing = nullptr;
}

/* ONE FRAME OF THE STICKER PLAYING, its words drawn into it as on its still. */
void fzn_conversation_view::play_frame()
{
	const qint64 ms = m_art->playing_for.elapsed();
	auto art = m_art->lottie.constFind(m_playing_key);

	if (!m_playing || art == m_art->lottie.constEnd() || ms >= PLAY_LOOP_MS * PLAY_LOOPS) {
		rest();
		return;
	}
	const float progress = (float)(ms % PLAY_LOOP_MS) / (float)PLAY_LOOP_MS;
	const fzn_sticker_render_result r = fzn_sticker_render_art((const uint8_t *)art.value().constData(),
	                                                           (size_t)art.value().size(),
	                                                           (uint8_t)m_art->moving_format.value(m_playing_key,
	                                                                                               FZN_STICKER_LOTTIE),
	                                                           QSize(STICKER_PX, STICKER_PX), progress);
	if (r.pixmap.isNull())
		return;
	QPixmap shown = r.pixmap;
	const QString words = m_playing->data(ROLE_STICKER_TEXT).toString();
	const QByteArray sticker = m_playing->data(ROLE_STICKER).toByteArray();
	if (!words.isEmpty()) {
		fzn_sticker_entry_t *box = new fzn_sticker_entry_t;
		if (sticker_box(sticker.left(144), sticker.mid(145).toULongLong(), box))
			shown = fzn_sticker_with_text(shown, box, words);
		delete box;
	}
	m_playing->setIcon(QIcon(shown));
}

bool fzn_conversation_view::playing() const { return m_playing != nullptr; }

/* A POP-UP STICKER CHOSEN, sec 1302: its pop-up art across the log for one
 * loop -- played where it is a Lottie one this build draws, still
 * otherwise -- then gone; any other line chosen, or none, takes it away.
 * AN EFFECT STICKER (sec 1315) the same, but behind the lines: painted on
 * the log's background, the words over it. */
void fzn_conversation_view::pop(QListWidgetItem *item)
{
	const QByteArray sticker = item ? item->data(ROLE_STICKER).toByteArray() : QByteArray();
	fzn_sticker_entry_t *box;

	unpop();
	if (sticker.size() <= 145)
		return;
	box = new fzn_sticker_entry_t;
	const qulonglong id = sticker.mid(145).toULongLong();
	const bool known = sticker_box(sticker.left(144), id, box);
	const bool popup = known && box->type == FZN_STICKER_POPUP, effect = known && box->type == FZN_STICKER_EFFECT;
	delete box;
	if (!popup && !effect)
		return;
	if (!m_art->popup_art.contains(sticker)) {
		uint8_t *bytes = nullptr, format = 0;
		size_t len = 0;

		if (fzn_rpc_sticker_art(&m_rpc->c, sticker.constData(), 144, id, FZN_STICKER_POPUP_ART, ART_MAX, &bytes,
		                        &len, &format)
		    != FZN_RPC_OK) {
			free(bytes);
			return;
		}
		m_art->popup_art.insert(sticker, QByteArray((const char *)bytes, (int)len));
		m_art->popup_format.insert(sticker, format);
		free(bytes);
	}
	m_art->popping = sticker;
	m_art->behind = effect;
	m_art->popped_for.start();
	if (!effect) {
		m_popup->setGeometry(m_lines->viewport()->rect());
		m_popup->show();
		m_popup->raise();
	}
	pop_frame();
	if (!m_art->popping.isEmpty())
		m_pop->start();
}

void fzn_conversation_view::unpop()
{
	m_pop->stop();
	m_popup->hide();
	m_art->popping.clear();
	if (m_art->behind) {
		m_art->behind = false;
		m_art->behind_frame = QPixmap();
		m_lines->viewport()->update();
	}
}

/* THE EFFECT'S FRAME, under the lines: the viewport's background is filled
 * before its paint event reaches this filter, and the lines are painted
 * after it, so the frame lies between the two. */
bool fzn_conversation_view::open_line_menu(const QPoint &at)
{
	const int row = m_lines->row(m_lines->itemAt(at));
	const QStringList actions = line_actions(row);
	if (actions.isEmpty() || m_several->choosing())
		return false;
	QMenu menu, *react = nullptr;
	/* THE REACTIONS UNDER ONE ENTRY, each by itself there: seven rows of the menu
	 * on a phone, whose height the acts need. */
	for (const QString &a : actions) {
		QString words = a;

		for (const QString &r : reactions())
			if (a == react_words(r))
				words = r;
		if (words == a && a != tr("Take back your reaction")) {
			menu.addAction(a)->setData(a);
			continue;
		}
		if (!react)
			react = menu.addMenu(tr("React"));
		react->addAction(words)->setData(a);
	}
	const QString key = choice_key(m_lines->item(row)), in = m_contact;
	QAction *chosen = fzn_menu_exec(&menu, m_lines, m_lines->viewport()->mapToGlobal(at));
	if (chosen)
		(void)line_act(row_still(key, in), chosen->data().toString());
	return true;
}

void fzn_conversation_view::on_add_packs(std::function<void()> add) { m_picker->on_add_packs(std::move(add)); }

/* THE FILES a drop or the clipboard holds, that are files here. */
static QStringList files_in(const QMimeData *what)
{
	QStringList out;

	for (const QUrl &url : what ? what->urls() : QList<QUrl>())
		if (url.isLocalFile() && QFileInfo(url.toLocalFile()).isFile())
			out << url.toLocalFile();
	return out;
}

/* A PICTURE ITSELF, copied from another program: not one that comes with words,
 * as a page's or a table's does, which are what was meant. */
static bool picture_in(const QMimeData *what) { return what && what->hasImage() && !what->hasText() && !what->hasUrls(); }

bool fzn_conversation_view::offer_dropped(const QMimeData *what)
{
	QStringList files = files_in(what);

	if (m_contact.isEmpty() || (files.isEmpty() && !picture_in(what)))
		return false;
	if (files.isEmpty()) {
		const QImage img = qvariant_cast<QImage>(what->imageData());
		const QString path = keep_file(QStringLiteral("picture-%1.png")
		                                       .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"))));
		if (img.isNull() || path.isEmpty() || !img.save(path, "PNG")) {
			let_go(path);
			m_notice->say(tr("The picture pasted could not be read."));
			return true;
		}
		files << path;
	}
	return stage_files(files);
}

/* ONE AFTER ANOTHER: the next once the one before has gone, and none after one
 * that was stopped, as Stop is of them all. */
void fzn_conversation_view::send_next_file()
{
	if (m_to_send.isEmpty())
		return;
	if (m_sending->running()) {
		QTimer::singleShot(100, this, [this]() { send_next_file(); });
		return;
	}
	m_from_batch = true;
	const bool begun = send_one_file(m_to_send_to, m_to_send.takeFirst());
	m_from_batch = false;
	/* REFUSED BEFORE IT BEGAN: the rest not sent, and the batch over. */
	if (!begun) {
		m_to_send.clear();
		m_batch = sending_batch();
	}
	else if (!m_to_send.isEmpty())
		send_next_file();
}

/* A FILE THIS VIEW MAKES TO SEND, `name` in a directory of its own, kept by
 * its path; empty where none could be made. */
QString fzn_conversation_view::keep_file(const QString &name)
{
	auto *made = new QTemporaryDir;

	if (!made->isValid()) {
		delete made;
		return QString();
	}
	const QString path = made->filePath(name);
	m_kept.insert(path, made);
	return path;
}

/* WHETHER ANOTHER CONVERSATION HAS IT STILL: staged, to be sent or offered again there, or what
 * a picture changed was made of. */
bool fzn_conversation_view::still_wanted(const QString &path) const
{
	for (const QStringList &paths : m_staged)
		if (paths.contains(path))
			return true;
	for (const QPair<QString, QString> &t : m_tries)
		if (t.second == path)
			return true;
	for (const changed_picture &c : m_changed)
		if (c.from == path)
			return true;
	return false;
}

/* ONE THIS VIEW MADE, sent or let go: its directory removed. Any other path,
 * the person's own file, is left where it is. */
void fzn_conversation_view::let_go(const QString &path)
{
	if (still_wanted(path))
		return;
	/* AND THE ONE IT WAS MADE OF, sec 2302, where this view had made that too. */
	const changed_picture was = m_changed.take(path);

	const bool from_too = !was.from.isEmpty() && !still_wanted(was.from);

	if (from_too)
		delete m_kept.take(was.from);
	delete m_kept.take(path);
	/* A HOST'S COPY, sec 2320, the host's to remove. */
	for (const QString &lent : { path, was.from })
		if (const auto over = lent == path || from_too ? m_lent.take(lent) : nullptr; over)
			over(lent);
}

/* WHAT CAME OF ONE FILE SENT (sec 2036). Alone, said, a failure with Send
 * again where the file is still there. One of several, counted, and what
 * came of all of them said once the last has gone -- before, each one's
 * "Sent" was said over the one before, and a failure in the middle was
 * gone by the time the person looked. A file this view made is let go of
 * once sent, and kept while it is not. */
void fzn_conversation_view::sent_one(const QString &conversation, const QString &from, const QString &name,
                                     const QString &why, const QString &said, bool batch)
{
	batch = batch && m_batch.total > 1;

	if (why.isEmpty()) {
		m_tries.remove(qMakePair(conversation, from));
		let_go(from);
		m_meant.remove(from);
		m_due.remove(from);
		m_captions.remove(caption_place(conversation, from));
	}
	if (!batch) {
		if (why.isEmpty())
			m_notice->say_briefly(said);
		else if (const QString text = tr("%1 could not be sent: %2").arg(fzn_own_way(name), why); !put_back(conversation, from, text))
			offer_again(conversation, text, { from });
		return;
	}
	if (why.isEmpty())
		m_batch.sent++;
	else {
		m_batch.failed << tr("%1 could not be sent: %2").arg(fzn_own_way(name), why);
		m_batch.again << from;
	}
	if (m_batch.sent + (int)m_batch.failed.size() < m_batch.total) {
		if (why.isEmpty())
			m_notice->say_briefly(m_batch.failed.isEmpty()
			                              ? said
			                              : tr("%1 (%2)").arg(said, m_batch.failed.join(QLatin1String("; "))));
		else
			m_notice->say(m_batch.failed.join(QLatin1String("; ")));
		return;
	}
	const sending_batch done = m_batch;
	m_batch = sending_batch();
	if (done.failed.isEmpty()) {
		m_notice->say_briefly(tr("Sent all %n files.", nullptr, done.total));
		return;
	}
	offer_again(conversation,
	            tr("%1 of %2 sent; %3.").arg(done.sent).arg(done.total).arg(done.failed.join(QLatin1String("; "))),
	            done.again);
}

/* A FAILURE SAID, told the host's log, and Send again offered for what is
 * still there; Let it go beside it for what this view made, which is kept
 * until one or the other. */
void fzn_conversation_view::offer_again(const QString &conversation, const QString &text, const QStringList &paths)
{
	QStringList there, made;

	for (const QString &p : paths) {
		if (!p.isEmpty() && QFileInfo::exists(p))
			there << p;
		if (m_kept.contains(p))
			made << p;
	}
	m_notice->told(text);
	if (there.isEmpty() || conversation.isEmpty()) {
		m_notice->say(text);
		return;
	}
	/* DAMAGED, and never begun: told of now, so that it goes at the person's word. */
	bool damaged = true;
	for (const QString &p : std::as_const(there))
		damaged = damaged && m_damaged_told.contains(p);
	m_notice->offer(
	        text, damaged ? tr("Send anyway") : tr("Send again"),
	        [this, conversation, there]() {
		        if (there.size() == 1)
			        (void)send_one_file(conversation, there.first());
		        else
			        (void)begin_files(conversation, there);
	        },
	        made.isEmpty() ? QString() : tr("Let it go"), [this, conversation, made]() {
		        for (const QString &p : made) {
			        m_tries.remove(qMakePair(conversation, p));
			        let_go(p);
		        }
		        m_notice->say_briefly(tr("Let go; nothing more will be sent."));
	        });
}

void fzn_conversation_view::dragEnterEvent(QDragEnterEvent *event)
{
	if (!m_contact.isEmpty() && (!files_in(event->mimeData()).isEmpty() || picture_in(event->mimeData())))
		event->acceptProposedAction();
}

void fzn_conversation_view::dropEvent(QDropEvent *event)
{
	if (offer_dropped(event->mimeData()))
		event->acceptProposedAction();
}

void fzn_conversation_view::on_play(std::function<void(const QByteArray &, const QString &)> play)
{
	m_play_file = std::move(play);
}

/* WHAT A PLAYER PLAYS, by its name, and here whole. */
bool fzn_conversation_view::playable(int row)
{
	static const char *const ENDS[] = { ".mp4", ".mov", ".m4v", ".webm", ".mkv", ".3gp", ".mp3",
		                            ".flac", ".ogg", ".opus", ".m4a", ".wav", ".aac" };
	const QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;
	const QByteArray ref = item ? item->data(ROLE_FILE).toByteArray() : QByteArray();
	const QString name = QString::fromUtf8(ref.mid(72));
	fzn_rpc_blob_status_resp_t st;
	bool is = false;

	for (const char *end : ENDS)
		is = is || name.endsWith(QLatin1String(end), Qt::CaseInsensitive);
	memset(&st, 0, sizeof st);
	return is && m_play_file
	       && fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) == FZN_RPC_OK && st.known
	       && st.complete;
}

/* THE CHOSEN LINE PLAYED, by this view or by the host (sec 2015). */
bool fzn_conversation_view::play_chosen()
{
	const int at = m_lines->currentRow();

	return play_voice(at) || play_line(at);
}

bool fzn_conversation_view::play_line(int row)
{
	if (!playable(row))
		return false;
	const QByteArray ref = m_lines->item(row)->data(ROLE_FILE).toByteArray();
	/* ONE SOUND AT A TIME: a voice message is held for it. */
	fzn_hush();
	m_play_file(ref.left(32), QString::fromUtf8(ref.mid(72)));
	return true;
}

/* A PRESS ON THE LINES LET GO (sec 2015): where it began, the line under it
 * chosen, and what it offers offered; dragged, it was a scroll, and the line
 * chosen before is the current one again, offering nothing anew. A drag of
 * the finger chose each line it began on, and a notice the person had just
 * dismissed came back with every scroll -- the press made the line current
 * before anyone could tell a tap from a drag. A phone's scroller lets a
 * drag go far off the list, which reads as dragged here too. */
void fzn_conversation_view::press_ended(const QPoint &at)
{
	m_pressing = false;
	/* THE DAY OVER A LINE IS NOT THE LINE, sec 2154: a tap there opens nothing. */
	m_tapped_over = false;
	if (const QListWidgetItem *item = m_lines->itemAt(at)) {
		QStyleOptionViewItem option;

		option.font = m_lines->font();
		m_tapped_over = at.y() < m_lines->visualItemRect(item).top()
		                                 + bubble_delegate::over(option, m_lines->model()->index(m_lines->row(item), 0));
	}
	/* Treated as a drag: the line chosen before stays the chosen one. */
	if (m_tapped_over)
		m_press_dragged = true;
	if (!m_press_dragged && (at - m_hold_at).manhattanLength() <= QApplication::startDragDistance()) {
		if (!m_several->choosing())
			select_line(m_lines->currentRow());
		return;
	}
	int chosen = -1;
	for (int i = 0; !m_chosen.isEmpty() && i < m_lines->count() && chosen < 0; i++)
		if (choice_key(m_lines->item(i)) == m_chosen)
			chosen = i;
	const QSignalBlocker quiet(m_lines);
	const bool scrolls = m_lines->hasAutoScroll();
	m_lines->setAutoScroll(false);
	if (chosen >= 0)
		m_lines->setCurrentRow(chosen);
	else
		m_lines->setCurrentRow(-1);
	m_lines->setAutoScroll(scrolls);
}

bool fzn_conversation_view::eventFilter(QObject *watched, QEvent *event)
{
	/* THE HELD PRESS: begun by a left press, let go by a release, a move
	 * past the drag distance or the pointer leaving. */
	if ((watched == m_large || watched == m_large_save || watched == m_large_back) && event->type() == QEvent::KeyPress
	    && (static_cast<QKeyEvent *>(event)->key() == Qt::Key_Escape
	        || static_cast<QKeyEvent *>(event)->key() == Qt::Key_Back)) {
		close_picture();
		return true;
	}
	if (watched == m_picker && event->type() == QEvent::KeyPress
	    && static_cast<QKeyEvent *>(event)->key() == Qt::Key_Escape && stickers_shown()) {
		show_stickers(false);
		m_stickers->setFocus();
		return true;
	}
	if (watched == m_lines->viewport() && m_hold) {
		const QEvent::Type t = event->type();
		if (t == QEvent::MouseButtonPress) {
			const auto *press = static_cast<QMouseEvent *>(event);
			if (press->button() == Qt::LeftButton) {
				const QListWidgetItem *pressed = m_lines->itemAt(press->pos());
				m_pressing = true;
				m_press_dragged = false;
				m_hold_at = press->pos();
				m_hold_line = pressed ? pressed->text() : QString();
				if (pressed)
					m_hold->start(qMax(0, FZN_HOLD_MS - qtkit_finger_down_for()));
			}
		} else if (t == QEvent::MouseMove) {
			const auto *move = static_cast<QMouseEvent *>(event);
			if ((move->pos() - m_hold_at).manhattanLength() > QApplication::startDragDistance()) {
				m_hold->stop();
				m_press_dragged = m_pressing;
			}
		} else if (t == QEvent::MouseButtonRelease || t == QEvent::Leave) {
			m_hold->stop();
			if (t == QEvent::MouseButtonRelease && m_pressing)
				press_ended(static_cast<QMouseEvent *>(event)->pos());
		}
	}
	if (event->type() == QEvent::Paint && watched == m_lines->viewport() && m_art->behind
	    && !m_art->behind_frame.isNull()) {
		QPainter p(m_lines->viewport());
		const QRect room = m_lines->viewport()->rect();
		const QSize at = m_art->behind_frame.size() / m_art->behind_frame.devicePixelRatio();

		p.drawPixmap(room.center().x() - at.width() / 2, room.center().y() - at.height() / 2, m_art->behind_frame);
	}
	return QWidget::eventFilter(watched, event);
}

void fzn_conversation_view::pop_frame()
{
	const qint64 ms = m_art->popped_for.elapsed();
	auto art = m_art->popup_art.constFind(m_art->popping);

	if (art == m_art->popup_art.constEnd() || ms >= PLAY_LOOP_MS) {
		unpop();
		return;
	}
	const QSize room = m_lines->viewport()->size();
	const int side = qMax(STICKER_PX, qMin(room.width(), room.height()));
	const fzn_sticker_render_result r = fzn_sticker_render_art(
	        (const uint8_t *)art.value().constData(), (size_t)art.value().size(),
	        (uint8_t)m_art->popup_format.value(m_art->popping), QSize(side, side), (float)ms / (float)PLAY_LOOP_MS);
	if (r.pixmap.isNull()) {
		unpop();
		return;
	}
	if (m_art->behind) {
		m_art->behind_frame = r.pixmap;
		m_lines->viewport()->update();
		return;
	}
	m_popup->setPixmap(r.pixmap);
}

bool fzn_conversation_view::popped() const { return !m_art->popping.isEmpty() && !m_art->behind; }

bool fzn_conversation_view::effected() const { return !m_art->popping.isEmpty() && m_art->behind; }

/* AND THE COMPOSER'S PICKER PLAYS WITH IT, sec 1597, as `on_add_packs` is
 * handed on: a sticker touched there played its picture and not its sound,
 * whatever the host set (fuzzypickles, inbox 20261201T1636Z). */
void fzn_conversation_view::on_sound(std::function<void(const QString &)> play)
{
	m_picker->on_sound(play);
	m_sound = std::move(play);
}

/* THE CHOSEN STICKER'S SOUND, sec 1301, where its pack says it has one and
 * the host plays sounds: written once, then handed to the host's player
 * each time the sticker is chosen. */
void fzn_conversation_view::sound(QListWidgetItem *item)
{
	const QByteArray sticker = item->data(ROLE_STICKER).toByteArray();
	fzn_sticker_entry_t *box;

	if (!m_sound || sticker.size() <= 145)
		return;
	auto at = m_art->sound_at.constFind(sticker);
	if (at != m_art->sound_at.constEnd()) {
		m_sound(at.value());
		return;
	}
	box = new fzn_sticker_entry_t;
	const qulonglong id = sticker.mid(145).toULongLong();
	const bool has = sticker_box(sticker.left(144), id, box) && (box->flags & FZN_STICKER_FLAG_SOUND);
	delete box;
	if (!has || !m_art->sounds.isValid())
		return;
	const QString path = m_art->sounds.filePath(QStringLiteral("%1-%2").arg(QString::fromLatin1(sticker.left(16))).arg(id));
	const QByteArray p = path.toUtf8();
	uint64_t bytes = 0;
	if (fzn_rpc_sticker_sound(&m_rpc->c, sticker.constData(), 144, id, p.constData(), (size_t)p.size(), &bytes)
	    != FZN_RPC_OK)
		return;
	m_art->sound_at.insert(sticker, path);
	m_sound(path);
}

/* A STICKER'S BOX, sec 1295: its pack's stickers read once, and this one
 * as the overlay reads an entry -- the box, its paint and the main
 * rendition's size it is measured in. 0 where the pack will not list or
 * holds no such sticker. */
int fzn_conversation_view::sticker_box(const QByteArray &pack, qulonglong id, fzn_sticker_entry_t *out)
{
	auto held = m_art->boxes.constFind(pack);

	if (held == m_art->boxes.constEnd()) {
		auto *items = new fzn_rpc_node_sticker_items_resp_t;
		QHash<qulonglong, fzn_rpc_node_sticker_item_t> by_id;

		memset(items, 0, sizeof *items);
		if (fzn_rpc_sticker_items(&m_rpc->c, pack.constData(), (size_t)pack.size(), items) == FZN_RPC_OK)
			for (size_t i = 0; i < items->count; i++)
				by_id.insert((qulonglong)items->entries[i].id, items->entries[i]);
		delete items;
		held = m_art->boxes.insert(pack, by_id);
	}
	auto one = held.value().constFind(id);
	if (one == held.value().constEnd())
		return 0;
	memset(out, 0, sizeof *out);
	out->id = one->id;
	out->type = one->type;
	out->flags = one->flags;
	out->text_limit = one->text_limit;
	out->text_x = one->text_x;
	out->text_y = one->text_y;
	out->text_w = one->text_w;
	out->text_h = one->text_h;
	out->text_fill = one->text_fill;
	out->text_ink = one->text_ink;
	out->text_turn = one->text_turn;
	out->renditions[0].role = FZN_STICKER_MAIN;
	out->renditions[0].width = one->main_w;
	out->renditions[0].height = one->main_h;
	out->rendition_count = one->main_w && one->main_h ? 1u : 0u;
	return 1;
}

void fzn_conversation_view::draw_stickers()
{
	for (int i = 0; i < m_lines->count(); i++) {
		QListWidgetItem *item = m_lines->item(i);
		const QByteArray sticker = item->data(ROLE_STICKER).toByteArray();
		const QString words = item->data(ROLE_STICKER_TEXT).toString();
		if (sticker.size() <= 145)
			continue;
		/* ONE DRAWING A STICKER AND ITS WORDS: the same sticker sent with
		 * other words is another drawing. */
		const QByteArray key = sticker + '\n' + words.toUtf8();
		auto held = m_art->drawn.constFind(key);
		if (held != m_art->drawn.constEnd()) {
			if (!held.value().isNull())
				item->setIcon(held.value());
			continue;
		}
		uint8_t *bytes = nullptr;
		size_t len = 0;
		uint8_t format = 0;
		const qulonglong id = sticker.mid(145).toULongLong();
		/* THE MAIN RENDITION, at STICKER_PX (sec 1295); the thumbnail where
		 * the pack carries no main one. */
		int got = fzn_rpc_sticker_art(&m_rpc->c, sticker.constData(), 144, id, FZN_STICKER_MAIN, ART_MAX, &bytes,
		                              &len, &format)
		          == FZN_RPC_OK;
		if (!got) {
			free(bytes);
			bytes = nullptr;
			got = fzn_rpc_sticker_art(&m_rpc->c, sticker.constData(), 144, id, FZN_STICKER_THUMB, ART_MAX, &bytes,
			                          &len, &format)
			      == FZN_RPC_OK;
		}
		/* NOT HERE YET: looked for again (sec 1534), and a minute after the
		 * first miss left as its words, drawn as nothing (sec 1563). */
		if (!got) {
			if (!m_art_clock.isValid())
				m_art_clock.start();
			const qint64 now = m_art_clock.elapsed();
			auto since = m_art_since.constFind(key);
			if (since == m_art_since.constEnd())
				m_art_since.insert(key, now);
			else if (now - since.value() >= m_art_wait_ms)
				m_art->drawn.insert(key, QIcon());
		}
		if (got) {
			QIcon icon;
			/* WHAT MOVES IS KEPT TO PLAY, sec 1300 and 1322: a Lottie, and a
			 * raster sticker of more than one frame. */
			if (format == FZN_STICKER_LOTTIE || fzn_sticker_render_frames(bytes, len, format) > 1) {
				m_art->lottie.insert(key, QByteArray((const char *)bytes, (int)len));
				m_art->moving_format.insert(key, format);
			}
			/* LOTTIE TOO where thorvg is built in, sec 1151. */
			const fzn_sticker_render_result r =
			        fzn_sticker_render_art(bytes, len, format, QSize(STICKER_PX, STICKER_PX));
			if (!r.pixmap.isNull()) {
				QPixmap shown = r.pixmap;
				fzn_sticker_entry_t *box = new fzn_sticker_entry_t;

				/* A MESSAGE OR NAME STICKER CARRIES THE SENDER'S WORDS, drawn
				 * into its box as sent (sec 1295). */
				if (!words.isEmpty() && sticker_box(sticker.left(144), id, box))
					shown = fzn_sticker_with_text(shown, box, words);
				delete box;
				icon = QIcon(shown);
			}
			m_art->drawn.insert(key, icon);
			if (!icon.isNull())
				item->setIcon(icon);
		}
		free(bytes);
	}
}

/* THE LINE BEING WRITTEN WHILE ONE IS RECORDED: how long it is, Send to send
 * it, and the button that began it lets it go. */
void fzn_conversation_view::voice_controls()
{
	const bool on = m_voice->recording();

	m_strip->show_of();
	if (on && m_line_hint.isEmpty())
		m_line_hint = m_text->placeholderText();
	m_text->setEnabled(!on);
	/* THE HINT PUT BACK ONLY WHERE ONE WAS PUT ASIDE: discard_voice or
	 * send_voice with nothing recorded -- as a host does to free the
	 * microphone for a call -- set the box's hint from an empty one, and
	 * "Write a line" was gone until the program started again
	 * (fuzzypickles' walk, 20261224T0251Z). */
	if (on) {
		m_text->setPlaceholderText(tr("Recording, %1").arg(fzn_voice_clock(m_voice->seconds())));
	} else if (!m_line_hint.isEmpty()) {
		m_text->setPlaceholderText(m_line_hint);
		m_line_hint.clear();
	}
	m_stickers->setEnabled(!on);
	m_send_file->setEnabled(!on && !m_contact.isEmpty());
	m_record->setText(on ? tr("Discard") : tr("Voice"));
	m_record->setAccessibleName(on ? tr("Let go what is recorded") : tr("Record a voice message"));
	m_send->setAccessibleName(on ? tr("Send the voice message") : QString());
}

void fzn_conversation_view::voice_changed()
{
	if (m_voice->recording()) {
		voice_controls();
		if (!m_voice->trouble().isEmpty())
			m_notice->say(m_voice->trouble());
		return;
	}
	m_strip->show_of();
	if (m_voice->playing())
		return;
	/* HELD, and Play beside it: said, and gone by itself once it goes on. */
	if (m_voice->paused() && !m_voice->trouble().isEmpty())
		m_notice->say_briefly(m_voice->trouble());
	else if (!m_voice->trouble().isEmpty())
		say_voice_trouble();
	else if (!m_voice->paused() && m_voice->ended()) {
		say_heard();
		play_next();
	}
}

/* WHAT STOPPED A RECORDING, and where the platform refused the microphone
 * the way on, the host's (fuzzypickles' Android walk, item 12): said in
 * words alone, the refusal left a phone's person nowhere to go. */
void fzn_conversation_view::say_voice_trouble()
{
	if (m_voice->refused() && fzn_can_allow())
		m_notice->offer(m_voice->trouble(), fzn_allow_words(), []() { (void)fzn_allow(FZN_ALLOW_MICROPHONE); });
	else
		m_notice->say(m_voice->trouble());
}

bool fzn_conversation_view::record_voice()
{
	/* WORDS TYPED ARE NOT LOST to it: they are sent or rubbed out first. */
	if (m_contact.isEmpty() || !m_text->text().isEmpty() || !m_words_pack.isEmpty()) {
		m_notice->say(tr("Send what is written first, or rub it out."));
		return false;
	}
	if (!m_voice->record()) {
		if (!m_voice->trouble().isEmpty())
			say_voice_trouble();
		return false;
	}
	show_stickers(false);
	m_notice->clear();
	voice_controls();
	return true;
}

void fzn_conversation_view::discard_voice()
{
	m_voice->discard();
	voice_controls();
}

bool fzn_conversation_view::send_voice()
{
	/* ONE SENDING ALREADY: this goes on being recorded rather than be lost. */
	if (m_sending->running()) {
		m_notice->say(tr("A file is being sent; wait for it, or stop it."));
		return false;
	}
	const int seconds = m_voice->seconds();
	const QByteArray file = m_voice->finish();
	voice_controls();
	if (file.isEmpty()) {
		m_notice->say(m_voice->trouble());
		return false;
	}
	/* IN A DIRECTORY OF ITS OWN until it is sent or let go (sec 2036), as it
	 * is read from there while it is taken in, and offered again from there
	 * where it was not sent: before, the next recording deleted the last,
	 * and one that failed was gone with nothing to send it again from. */
	const QString path = keep_file(fzn_voice_name(qMax(seconds, 1)));
	QFile f(path);
	if (path.isEmpty() || !f.open(QIODevice::WriteOnly) || f.write(file) != file.size() || !f.flush()) {
		m_notice->say(tr("The recording could not be kept: %1").arg(path.isEmpty() ? tr("no room for it") : f.errorString()));
		let_go(path);
		return false;
	}
	f.close();
	mean(m_contact, typing_key(), { path });
	return send_after(m_contact, path);
}

/* A VOICE MESSAGE HERE WHOLE, that this device can play. */
void fzn_conversation_view::on_take_photo(std::function<void(std::function<void(const QString &path)> taken)> take)
{
	m_take_photo = std::move(take);
}

/* THE HOST'S CAMERA, and what it took sent as a file is (sec 1773: smaller,
 * upright, without where it was taken) to the conversation open when it
 * was asked -- the person may have gone on to another meanwhile. */
bool fzn_conversation_view::take_photo() { return photo_for(false); }

/* ONE TAKEN FROM THE MENU is staged, for words to go with it (sec 2290). */
bool fzn_conversation_view::photo_for(bool stage)
{
	if (!m_take_photo || m_contact.isEmpty())
		return false;
	const QString to = m_contact;
	const QByteArray key = typing_key();
	QPointer<fzn_conversation_view> self(this);
	const QByteArray who = open_who();
	m_take_photo([self, to, key, who, stage](const QString &path) {
		if (!self || path.isEmpty())
			return;
		if (stage) {
			(void)self->stage_for(who, to, { path });
			return;
		}
		self->mean(to, key, { path });
		(void)self->send_after(to, path);
	});
	return true;
}

/* SENT NOW, OR AFTER THE FILE BEING SENT, sec 2071: what the person made
 * here -- a photo taken, a recording -- while another file went was told
 * to wait and was then in no list (fuzzypickles, 20261225T1436Z). It waits
 * in its own, said, and goes once nothing is being sent; a Stop stops the
 * file it was for, not what was made after it. */
bool fzn_conversation_view::send_after(const QString &conversation, const QString &path)
{
	if (conversation.isEmpty() || path.isEmpty())
		return false;
	if (!m_sending->running() && m_to_send.isEmpty() && m_waiting.isEmpty())
		return send_one_file(conversation, path);
	m_waiting.append(qMakePair(conversation, path));
	if (m_waiting_told)
		m_waiting_told();
	/* SAID, and so told the host's log. */
	m_notice->say(tr("%1 will be sent after the file being sent.").arg(fzn_own_way(qtkit_picked_name(path))));
	send_waiting();
	return true;
}

QList<QPair<QString, QString>> fzn_conversation_view::waiting() const { return m_waiting; }

void fzn_conversation_view::on_waiting_changed(std::function<void()> told) { m_waiting_told = std::move(told); }

void fzn_conversation_view::set_hidden_file_words(fzn_hidden_file_words_t words)
{
	m_hidden_file_words = std::move(words);
}

/* THE NEXT THAT WAITS, once nothing is being sent and no batch is left. */
void fzn_conversation_view::send_waiting()
{
	if (m_waiting.isEmpty())
		return;
	if (m_sending->running() || !m_to_send.isEmpty()) {
		/* ONE LOOK AT A TIME, however many wait. */
		if (m_waiting_look)
			return;
		m_waiting_look = true;
		QTimer::singleShot(100, this, [this]() {
			m_waiting_look = false;
			send_waiting();
		});
		return;
	}
	const QPair<QString, QString> next = m_waiting.takeFirst();
	if (m_waiting_told)
		m_waiting_told();
	/* SEVERAL THAT WAIT for one conversation are counted as files chosen together are, sec 2420:
	 * what came of one was said over by the next, and one not sent was in no list. */
	if (!m_batch.total) {
		int together = 1;

		while (together <= m_waiting.size() && m_waiting[together - 1].first == next.first)
			together++;
		if (together > 1)
			m_batch.total = together;
	}
	m_from_batch = m_batch.total > 1;
	if (!send_one_file(next.first, next.second) && m_from_batch)
		m_batch = sending_batch();
	m_from_batch = false;
	send_waiting();
}

bool fzn_conversation_view::voice_here(int row) const
{
	const QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;
	const QByteArray ref = item ? item->data(ROLE_FILE).toByteArray() : QByteArray();

	return !ref.isEmpty() && m_voice->can_play() && m_pictures->here.contains(ref.left(32));
}

/* THE LINE WHOSE MESSAGE IS PLAYED OR HELD, where it is now: -1 for none. */
int fzn_conversation_view::voice_row() const
{
	for (int i = m_lines->count(); !m_playing_line.isEmpty() && i-- > 0;)
		if (m_lines->item(i)->data(ROLE_ID).toByteArray() == m_playing_line)
			return i;
	return -1;
}

bool fzn_conversation_view::voice_on(int row) const
{
	return row >= 0 && (m_voice->playing() || m_voice->paused()) && row == voice_row();
}

bool fzn_conversation_view::play_voice(int row)
{
	/* THE ONE THAT PLAYS is held, and the one held goes on: a second press on its
	 * line began it from its beginning. */
	if (voice_on(row))
		return m_strip->hold();
	return begin_voice(row, true);
}

bool fzn_conversation_view::begin_voice(int row, bool asked)
{
	const QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;
	const QByteArray ref = item ? item->data(ROLE_FILE).toByteArray() : QByteArray();
	const QByteArray line = item ? item->data(ROLE_ID).toByteArray() : QByteArray();
	const qulonglong written = item ? item->data(ROLE_AT).toULongLong() : 0u;
	const int seconds = fzn_voice_named(QString::fromUtf8(ref.mid(72)));
	const unsigned hushed = fzn_hushed();

	if (seconds < 0 || !m_voice->can_play() || m_voice->recording() || m_pictures->voice.running()
	    || !m_pictures->here.contains(ref.left(32)))
		return false;
	return m_pictures->voice.start(
	        m_rpc, ref.left(32), FZN_PICTURE_BYTES_MAX, [](const QByteArray &first) { return first.startsWith("OggS"); },
	        [this, ref, line, written, hushed, asked](const QByteArray &file) {
		        /* SOMETHING ELSE TO BE HEARD began while this was read. */
		        if (m_voice->recording() || hushed != fzn_hushed())
			        return;
		        if (file.isEmpty() && voice_gone(ref))
			        return;
		        if (!m_voice->play(file)) {
			        m_strip->show_of();
			        m_notice->say(m_voice->trouble());
			        return;
		        }
		        m_playing_line = line;
		        m_playing_at = written;
		        m_heard_lines.insert(line);
		        m_heard_told.clear();
		        /* ITS OFFER TO PLAY, answered. */
		        if (asked && m_notice->offering() && !working())
			        m_notice->clear();
		        m_strip->show_of();
		        m_strip->begun();
	        });
}

/* A FILE LET GO OF HERE since its line was drawn ("Files kept here", sec 2301): said so, and
 * got again from what its line offers. Before, it was "no voice message that can be played". */
bool fzn_conversation_view::voice_gone(const QByteArray &ref)
{
	fzn_rpc_blob_status_resp_t st;

	memset(&st, 0, sizeof st);
	if (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) == FZN_RPC_OK && st.known && st.complete)
		return false;
	m_pictures->here.remove(ref.left(32));
	QListWidgetItem *chosen = m_lines->currentItem();
	if (chosen && chosen->data(ROLE_FILE).toByteArray() == ref)
		offer_for(chosen);
	else
		m_notice->say(tr("That voice message is no longer on this device."));
	return true;
}

/* THE ONE AFTER, where somebody said what they had to say in several: the next line, if it is a
 * voice message that came, is here, and was not heard yet, in this window or anywhere (sec
 * 2360). Anything else between them ends it, and so does the conversation not being looked at. */
void fzn_conversation_view::play_next()
{
	const int row = voice_row(), next = row + 1;

	m_playing_line.clear();
	if (row < 0 || next >= m_lines->count() || !isVisible() || !m_lines->item(row)->data(ROLE_IN).toBool())
		return;
	const QListWidgetItem *item = m_lines->item(next);
	const QByteArray line = item->data(ROLE_ID).toByteArray();
	if (item->data(ROLE_IN).toBool() && !m_heard_lines.contains(line) && !m_lines_heard.contains(line))
		(void)begin_voice(next, false);
}

/* EACH PICTURE ON ITS LINE, sec 1767: what is drawn already at once, so a
 * refresh does not blink; the rest read newest first, one at a time. */
void fzn_conversation_view::draw_pictures()
{
	m_pictures->wanted.clear();
	for (int i = m_lines->count() - 1; i >= 0; i--) {
		QListWidgetItem *item = m_lines->item(i);
		const QByteArray ref = item->data(ROLE_FILE).toByteArray(), root = ref.left(32);
		fzn_rpc_blob_status_resp_t st;

		const QString name = QString::fromUtf8(ref.mid(72));
		const bool voice = fzn_voice_named(name) >= 0;

		/* A PHONE'S OWN KIND, sec 2196: said for what it is, here or not, and not
		 * fetched for a picture that cannot be drawn. */
		if (ref.size() > 72 && fzn_picture_phones_named(name)) {
			say_picture(item, fzn_picture_words(FZN_PICTURE_PHONES, false));
			continue;
		}
		if (ref.size() <= 72 || item->data(ROLE_PICTURE).isValid() || (!voice && !fzn_picture_named(name))
		    || m_pictures->here.contains(root))
			continue;
		auto held = m_pictures->drawn.constFind(root);
		if (held != m_pictures->drawn.constEnd()) {
			if (!held.value().isNull()) {
				item->setData(ROLE_PICTURE, (QSizeF(held.value().size()) / held.value().devicePixelRatio()).toSize());
				item->setIcon(QIcon(held.value()));
			}
			say_picture(item, m_pictures->words.value(root));
			continue;
		}
		/* PAST WHAT IS READ FOR ONE, sec 1999: said too large once it is here,
		 * rather than left a bare file among pictures drawn. */
		if (file_size(ref) > FZN_PICTURE_BYTES_MAX) {
			memset(&st, 0, sizeof st);
			if (!voice && !m_pictures->words.contains(root)
			    && fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)root.constData(), &st) == FZN_RPC_OK && st.known
			    && st.complete) {
				m_pictures->words.insert(root, fzn_picture_words(FZN_PICTURE_TOO_LARGE, false));
				m_pictures->drawn.insert(root, QPixmap());
				say_picture(item, m_pictures->words.value(root));
			}
			continue;
		}
		if (m_pictures->wanted.contains(root))
			continue;
		memset(&st, 0, sizeof st);
		if (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)root.constData(), &st) == FZN_RPC_OK && st.known
		    && st.complete) {
			m_pictures->asked.remove(root);
			if (voice)
				m_pictures->here.insert(root);
			else
				m_pictures->wanted << root;
			continue;
		}
		/* LET GO OF HERE BY HAND, sec 2301: not fetched back for being looked at. */
		if (!st.known && st.why[0])
			continue;
		/* THIS USER'S OWN TOO, sec 2208: one sent from another device of theirs is not
		 * here either, and stood as a bare file's line. */
		if (m_pictures->asked.contains(root) || file_size(ref) > FZN_PICTURE_FETCH_MAX)
			continue;
		if (m_pictures->fetches < 0) {
			fzn_rpc_config_get_resp_t on;

			memset(&on, 0, sizeof on);
			m_pictures->fetches = fzn_rpc_config_get(&m_rpc->c, "message.pictures", 16, &on) == FZN_RPC_OK
			                      && on.value_len == 2 && !memcmp(on.value, "on", 2);
		}
		fzn_rpc_blob_fetch_resp_t out;
		/* A PICTURE FOR THE WINDOW's SAKE, sec 2400, a large one of which waits for Wi-Fi; what
		 * somebody said is a message, whatever its size. */
		if (m_pictures->fetches == 1
		    && (voice ? fzn_rpc_blob_fetch_ref : fzn_rpc_blob_fetch_itself)(
		               &m_rpc->c, (const uint8_t *)ref.constData(), (const uint8_t *)ref.constData() + 32, file_size(ref), &out)
		               == FZN_RPC_OK) {
			if (!voice)
				say_waits(file_size(ref));
			m_pictures->asked.insert(root);
			m_pictures->looks = 0;
			m_pictures_look->start();
		}
	}
	next_picture();
}

/* A PICTURE OF `bytes` WAITS FOR WI-FI, said once while nothing else is, with a person's Now. */
void fzn_conversation_view::say_waits(quint64 bytes)
{
	fzn_rpc_metered_t m;

	if (m_pictures->waits_said || !m_notice->text().isEmpty() || fzn_rpc_metered(&m_rpc->c, &m) != FZN_RPC_OK || !m.metered
	    || m.now || bytes <= m.limit)
		return;
	m_pictures->waits_said = true;
	m_notice->offer(tr("Large pictures wait for Wi-Fi."), tr("Get them now"), [this]() {
		if (fzn_rpc_metered_now(&m_rpc->c, 1) != FZN_RPC_OK)
			m_notice->say(failed_words(m_rpc));
		else
			m_notice->say_briefly(tr("Large files move now, until this connection is another."));
	});
}

void fzn_conversation_view::next_picture()
{
	if (m_pictures->wanted.isEmpty() || m_pictures->reading.running())
		return;
	const QByteArray root = m_pictures->wanted.takeFirst();
	const qreal dpr = devicePixelRatioF();

	(void)m_pictures->reading.start(m_rpc, root, QSize(PICTURE_PX, PICTURE_PX) * dpr, [this, root, dpr](const fzn_picture_got &got) {
		QPixmap pm = got.image.isNull() ? QPixmap() : QPixmap::fromImage(got.image);
		const QString words = fzn_picture_words(got.said, got.moves, got.still);

		pm.setDevicePixelRatio(dpr);
		m_pictures->drawn.insert(root, pm);
		m_pictures->words.insert(root, words);
		const bool at_end = m_follow;
		for (int i = 0; i < m_lines->count(); i++) {
			QListWidgetItem *item = m_lines->item(i);
			if (item->data(ROLE_FILE).toByteArray().left(32) != root)
				continue;
			if (!pm.isNull()) {
				item->setData(ROLE_PICTURE, (QSizeF(pm.size()) / dpr).toSize());
				item->setIcon(QIcon(pm));
			}
			say_picture(item, words);
		}
		/* THE LINE IS TALLER NOW, and a reader at the end stays there. */
		if (!pm.isNull() || !words.isEmpty()) {
			m_lines->doItemsLayout();
			if (at_end)
				m_lines->scrollToBottom();
		}
		QTimer::singleShot(0, this, [this]() { next_picture(); });
	});
}

bool fzn_conversation_view::pictured(int row) const
{
	const QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;

	return item && item->data(ROLE_PICTURE).isValid();
}

bool fzn_conversation_view::show_picture(int row)
{
	if (!pictured(row) || m_pictures->large.running())
		return false;
	const QByteArray ref = m_lines->item(row)->data(ROLE_FILE).toByteArray();

	m_pictures->name = QString::fromUtf8(ref.mid(72));
	m_pictures->ref = ref;
	return m_pictures->large.start(m_rpc, ref.left(32), large_room(), [this](const fzn_picture_got &got) {
		if (got.image.isNull()) {
			m_notice->say(tr("%1 could not be shown.").arg(fzn_own_way(m_pictures->name)));
			return;
		}
		m_pictures->shown = got.image;
		/* WHAT IS WRONG WITH IT is said over it too; that it moves, it does. */
		const QString words = got.said == FZN_PICTURE_WELL && !got.still ? QString() : fzn_picture_words(got.said, got.moves, got.still);
		m_large_name->setText(words.isEmpty() ? m_pictures->name : tr("%1. %2").arg(fzn_own_way(m_pictures->name), words));
		m_large->setAccessibleName(tr("%1, shown large: press to close").arg(fzn_own_way(m_pictures->name)));
		/* A MOVING ONE PLAYS, sec 1999, from its bytes, through the same four
		 * decoders: QMovie is told the format and guesses nothing. */
		if (got.moves && !got.bytes.isEmpty()) {
			m_pictures->moving = got.bytes;
			m_pictures->moving_from = new QBuffer(&m_pictures->moving);
			m_pictures->moving_from->open(QIODevice::ReadOnly);
			m_pictures->movie = new QMovie(m_pictures->moving_from, fzn_picture_format(got.bytes));
			connect(m_pictures->movie, &QMovie::frameChanged, this, [this]() { place_large(); });
		}
		m_large_box->show();
		m_large_box->raise();
		m_large->setFocus();
		place_large();
		if (m_pictures->movie)
			m_pictures->movie->start();
	});
}

bool fzn_conversation_view::picture_shown() const { return !m_large_box->isHidden(); }

bool fzn_conversation_view::picture_moving() const
{
	return m_pictures->movie && m_pictures->movie->state() == QMovie::Running;
}

bool fzn_conversation_view::save_shown_picture(const QString &path)
{
	if (!picture_shown() || m_pictures->ref.size() < 72)
		return false;
	/* THE ONE SHOWN AS IT WAS ASKED: another may be by the time the file dialog closes. */
	const QByteArray ref = m_pictures->ref;
	const QString where = path.isEmpty() ? QFileDialog::getSaveFileName(this, tr("Save the picture"), m_pictures->name) : path;
	return !where.isEmpty() && save_file(ref, where);
}

void fzn_conversation_view::close_picture()
{
	m_pictures->large.cancel();
	if (m_pictures->movie) {
		m_pictures->movie->stop();
		delete m_pictures->movie;
		m_pictures->movie = nullptr;
		delete m_pictures->moving_from;
		m_pictures->moving_from = nullptr;
		m_pictures->moving.clear();
	}
	if (m_large_box->isHidden())
		return;
	/* THE KEYS BACK TO THE LINES where the picture had them: it is closed as another
	 * conversation opens too, and whoever types there goes on typing. */
	const bool had_keys = m_large_box->isAncestorOf(QApplication::focusWidget());
	m_large_box->hide();
	m_large->setIcon(QIcon());
	m_pictures->shown = QImage();
	if (had_keys)
		m_lines->setFocus();
}

/* THE ROOM UNDER ITS BAR, in device pixels. */
QSize fzn_conversation_view::large_room() const
{
	const int bar = m_large_back->sizeHint().height() + 2 * m_large_box->layout()->contentsMargins().top()
	                + m_large_box->layout()->spacing();
	return QSize(width(), qMax(1, height() - bar)) * devicePixelRatioF();
}

/* OVER THE WHOLE VIEW, and no larger than the room under its bar. */
void fzn_conversation_view::place_large()
{
	if (!m_large_box || m_large_box->isHidden() || m_pictures->shown.isNull())
		return;
	const qreal dpr = devicePixelRatioF();
	const QSize room = large_room();
	const QSize was = m_pictures->shown.size();
	const QSize fit = was.width() > room.width() || was.height() > room.height()
	                          ? was.scaled(room, Qt::KeepAspectRatio).expandedTo(QSize(1, 1))
	                          : was;
	QImage img = m_pictures->shown;

	if (m_pictures->movie) {
		if (m_pictures->movie->scaledSize() != fit)
			m_pictures->movie->setScaledSize(fit);
		const QImage frame = m_pictures->movie->currentImage();
		if (!frame.isNull())
			img = frame;
	}
	if (img.size() != fit)
		img = img.scaled(fit, Qt::KeepAspectRatio, Qt::SmoothTransformation);
	img.setDevicePixelRatio(dpr);
	m_large_box->setGeometry(rect());
	m_large->setIconSize((QSizeF(img.size()) / dpr).toSize());
	m_large->setIcon(QIcon(QPixmap::fromImage(img)));
}

/* WHAT A PICTURE CAME TO, after its line's words, once (sec 1999). */
void fzn_conversation_view::say_picture(QListWidgetItem *item, const QString &words)
{
	if (words.isEmpty() || item->data(ROLE_PICTURE_SAID).isValid())
		return;
	/* OF THE PICTURE, so before the words it came with, which stand under it (sec 2290). */
	const QString body = item->data(ROLE_BODY).toString();
	const QVariant body_words = item->data(ROLE_BODY_WORDS), row_words = item->data(ROLE_ROW_WORDS);
	const int under = body_words.isValid() ? (int)(body_words.toInt() - (qsizetype)strlen(FZN_FILE_WORDS_UNDER)) : (int)body.size();
	const QString said = tr("%1. %2").arg(body.left(under), words) + body.mid(under);
	const int more = (int)(said.size() - body.size());
	QString text = item->text();
	int words_from = body_words.isValid() ? body_words.toInt() : 0, words_to = words_from + more;
	const QString body_in_row = fzn_own_way(body, &words_from), said_in_row = fzn_own_way(said, &words_to);
	const qsizetype at = text.indexOf(body_in_row);

	item->setData(ROLE_PICTURE_SAID, words);
	item->setData(ROLE_BODY, said);
	if (body_words.isValid())
		item->setData(ROLE_BODY_WORDS, body_words.toInt() + more);
	if (at < 0)
		return;
	if (row_words.isValid())
		item->setData(ROLE_ROW_WORDS, row_words.toInt() + words_to - words_from);
	item->setData(ROLE_ROW_SAYS, item->data(ROLE_ROW_SAYS).toInt() + (int)(said_in_row.size() - body_in_row.size()));
	item->setText(text.replace(at, body_in_row.size(), said_in_row));
}

void fzn_conversation_view::ask_sticker_words(const QByteArray &pack, quint64 id, int limit, const QString &what)
{
	if (pack.isEmpty() || limit <= 0)
		return;
	/* A LINE BEING CHANGED gives way, and what was typed before it is what is put aside. */
	if (!m_edit_of.isEmpty())
		reply_to(QByteArray());
	if (!m_later_id.isEmpty())
		later_let_go(true);
	m_words_pack = pack;
	m_words_id = id;
	show_stickers(false);
	m_drafts->set_aside();
	m_text->clear();
	m_text->setMaxLength(limit);
	m_text->setPlaceholderText(tr("Its words, up to %1").arg(fzn_count_words(limit, "character", "characters")));
	m_words_said->setText(what.isEmpty() ? tr("Words for the sticker") : tr("Words for %1").arg(what));
	m_words_row->show();
	show_staged();
	fzn_type_here(m_text);
}

bool fzn_conversation_view::sticker_waits_for_words() const { return !m_words_pack.isEmpty(); }

bool fzn_conversation_view::can_unsend_row(int row) { return may_unsend(row >= 0 ? m_lines->item(row) : nullptr); }

int fzn_conversation_view::waiting_for_packs() const
{
	int waiting = 0;

	for (int i = 0; i < m_lines->count(); i++) {
		const QListWidgetItem *item = m_lines->item(i);
		const QByteArray sticker = item->data(ROLE_STICKER).toByteArray();
		const QByteArray key = sticker + '\n' + item->data(ROLE_STICKER_TEXT).toString().toUtf8();
		if (sticker.size() > 145 && item->icon().isNull() && !m_art->drawn.contains(key))
			waiting++;
	}
	return waiting;
}

/* THE COMPOSER A LINE AGAIN, the sticker let go. */
void fzn_conversation_view::end_sticker_words()
{
	m_words_pack.clear();
	m_words_id = 0;
	m_text->setMaxLength(32767);
	m_text->setText(m_drafts->take_back());
	m_words_row->hide();
	reply_to(m_reply_to);
}

void fzn_conversation_view::set_art_wait_ms(int ms) { m_art_wait_ms = ms; }

int fzn_conversation_view::redraw_waiting()
{
	int waiting = 0, drawn_now = 0;

	for (int i = 0; i < m_lines->count(); i++) {
		QListWidgetItem *item = m_lines->item(i);
		const QByteArray sticker = item->data(ROLE_STICKER).toByteArray();
		const QByteArray key = sticker + '\n' + item->data(ROLE_STICKER_TEXT).toString().toUtf8();
		if (sticker.size() > 145 && item->icon().isNull() && !m_art->drawn.contains(key))
			waiting++;
	}
	if (!waiting)
		return 0;
	draw_stickers();
	draw_pictures();
	for (int i = 0; i < m_lines->count(); i++) {
		QListWidgetItem *item = m_lines->item(i);
		if (item->data(ROLE_STICKER).toByteArray().size() > 145 && !item->icon().isNull())
			drawn_now++;
	}
	return drawn_now;
}

bool fzn_conversation_view::keep_pack()
{
	QListWidgetItem *item = m_lines->currentItem();
	const QByteArray sticker = item ? item->data(ROLE_STICKER).toByteArray() : QByteArray();
	uint8_t root[32];
	int host_only = 0;

	if (sticker.size() <= 145 || !item->data(ROLE_IN).toBool())
		return false;
	/* KEPT ALREADY, said so and asked no more (sec 1534): keeping it again
	 * answered as if it were new. A listing that cannot be read keeps it
	 * as before. */
	{
		fzn_rpc_sticker_packs_t packs;
		const QByteArray root = QByteArray::fromHex(sticker.left(64));
		bool held = false;

		memset(&packs, 0, sizeof packs);
		if (fzn_rpc_sticker_list(&m_rpc->c, &packs) == FZN_RPC_OK)
			for (size_t i = 0; i < packs.count && !held; i++)
				held = root.size() == 32 && !memcmp(packs.entries[i].root, root.constData(), 32);
		fzn_rpc_sticker_packs_release(&packs);
		if (held) {
			m_notice->say(tr("Already in your picker."));
			return true;
		}
	}
	if (fzn_rpc_sticker_keep(&m_rpc->c, sticker.constData(), 144, root, &host_only) != FZN_RPC_OK) {
		m_notice->say(failed_words(m_rpc));
		return false;
	}
	/* KEPT FOR THIS HOST ALONE where it may not set the estate's settings,
	 * as put answers. */
	m_notice->say(host_only ? tr("Kept the pack, on this device only.") : tr("Kept the pack with your stickers."));
	return true;
}

bool fzn_conversation_view::drawn(int row) const
{
	QListWidgetItem *item = row >= 0 ? m_lines->item(row) : nullptr;
	return item && !item->icon().isNull();
}

void fzn_conversation_view::resizeEvent(QResizeEvent *event)
{
	QWidget::resizeEvent(event);
	apply_touch();
	place_large();
}

void fzn_conversation_view::set_touch(int on)
{
	m_touch_pin = on < 0 ? -1 : on ? 1 : 0;
	apply_touch();
}

/* THE LEAST the line being written is given beside its buttons, in characters. */
#define FZN_LINE_LEAST_CHARS 20

void fzn_conversation_view::apply_touch()
{
	m_bubbles->narrow = m_touch_pin < 0 ? fzn_phone_layout(width()) : m_touch_pin == 1;
	/* BUBBLES WRAP, so nothing is ever beside the screen. */
	m_lines->setHorizontalScrollBarPolicy(m_bubbles->narrow ? Qt::ScrollBarAlwaysOff : Qt::ScrollBarAsNeeded);
	/* A FINGER'S TARGETS ON A PHONE, sec 1253: every button and the line
	 * being written at least FZN_NOTICE_LINE_TOUCH_PX tall. */
	/* EVERY BUTTON the view shows: React (sec 1282) and the reply's Cancel
	 * (sec 1527) came after the list was written and stayed 25 px tall on a
	 * phone beside a 48 px Older lines. */
	/* AND OF A FINGER, sec 1876: a narrow window under a mouse is a layout. */
	const bool finger = m_touch_pin < 0 ? m_bubbles->narrow && qtkit_finger() : m_touch_pin == 1;
	for (QWidget *w : { (QWidget *)m_send, (QWidget *)m_send_file, (QWidget *)m_stickers, (QWidget *)m_record, (QWidget *)m_older,
	                    (QWidget *)m_react, (QWidget *)m_reply_cancel, (QWidget *)m_words_cancel, (QWidget *)m_text,
	                    (QWidget *)m_find_open, (QWidget *)m_below, (QWidget *)m_large_save, (QWidget *)m_large_back,
	                    (QWidget *)m_later_cancel, (QWidget *)m_send_later })
		w->setMinimumHeight(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_find->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_line_people->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_poll->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	for (QPushButton *b : m_pin->buttons())
		b->setMinimumHeight(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_going->button()->setMinimumHeight(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	for (QPushButton *b : m_several->buttons())
		b->setMinimumHeight(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_poll_ask->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_send_on->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_space->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_meet_pick->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_meet_ask->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_later->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_later_when->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_staged_bar->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_picture_edit->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_named->setMinimumHeight(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	m_names->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	/* A FINGER ON SEND LEAVES THE LINE ITS FOCUS, sec 1751: taking it shut
	 * the phone's keyboard after every message. Tab still reaches it. */
	m_send->setFocusPolicy(finger ? Qt::TabFocus : Qt::StrongFocus);
	m_notice->set_touch(finger);
	m_strip->set_least_height(finger ? FZN_NOTICE_LINE_TOUCH_PX : 0);
	/* BY HEIGHT TOO, sec 1762: held sideways there is width for one row, and
	 * none to spare above it. Upright with its keyboard up a phone is low as
	 * well, and that is when stickers are suggested. */
	m_low = m_bubbles->narrow && width() >= 2 * height();
	m_title->setVisible(m_title_shown && !m_low);
	draw_face();
	m_suggest->setVisible(m_suggest->count() > 0 && !m_low);
	/* AND WHERE ITS BUTTONS WOULD CROWD IT: a host pinning touch off at a
	 * phone's width, or a font twice as large, left the line 40 to 70 px
	 * beside Sticker, Send a file and Send (fuzzypickles' a11y walk). */
	int beside = 0;
	for (QWidget *b : { (QWidget *)m_stickers, (QWidget *)m_send_file, (QWidget *)m_send })
		beside += b->sizeHint().width() + m_write->horizontalSpacing();
	if (m_records)
		beside += m_record->sizeHint().width() + m_write->horizontalSpacing();
	if (m_can_later)
		beside += m_send_later->sizeHint().width() + m_write->horizontalSpacing();
	const bool crowded = width() - beside < FZN_LINE_LEAST_CHARS * fontMetrics().averageCharWidth();
	lay_write((m_bubbles->narrow && !m_low) || crowded);
	m_lines->doItemsLayout();
}

void fzn_conversation_view::lay_write(bool narrow)
{
	const bool records = m_records;
	QVector<QWidget *> buttons{ m_stickers, m_send_file };
	if (records)
		buttons << m_record;
	/* LATER HAS ITS OWN BUTTON WHERE THE LINE IS BESIDE THEM, and is in File's menu where
	 * four fill a phone's width. */
	const bool later = m_can_later && !narrow;
	if (later)
		buttons << m_send_later;
	buttons << m_send;
	m_record->setVisible(records);
	m_send_later->setVisible(later);
	m_send_file->setAccessibleName(m_can_later && !later ? tr("Send a file or a poll, or send later") : tr("Send a file or a poll"));
	m_write->removeWidget(m_record);
	m_write->removeWidget(m_send_later);
	const int n = (int)buttons.size();
	/* ONLY AS WIDE AS ITS WORDS on a phone: a style's least button, four
	 * abreast, is wider than 320 px. */
	for (QWidget *b : buttons) {
		const QFontMetrics fm = b->fontMetrics();
		const int words = b == m_record ? qMax(fm.horizontalAdvance(tr("Voice")), fm.horizontalAdvance(tr("Discard")))
		                                : fm.horizontalAdvance(static_cast<QPushButton *>(b)->text());
		/* AND NO LEAST IN A WIDE WINDOW: five abreast would keep it from being
		 * made narrow, where they are laid out otherwise before any is cut. */
		b->setMinimumWidth(narrow ? words + 12 : 1);
	}

	m_write->removeWidget(m_text);
	for (QWidget *b : buttons)
		m_write->removeWidget(b);
	m_write->addWidget(m_text, 0, 0, 1, narrow ? n : 1);
	for (int i = 0; i < n; i++)
		m_write->addWidget(buttons[i], narrow ? 1 : 0, narrow ? i : i + 1);
	for (int c = 0; c < 6; c++)
		m_write->setColumnStretch(c, narrow ? (c < n ? 1 : 0) : (c == 0 ? 1 : 0));
	fzn_tab_as_read(this);
}

bool fzn_conversation_view::write_row_alone() const
{
	int row = 0, col = 0, rows = 0, cols = 0, at = m_write->indexOf(m_text);

	if (at < 0)
		return false;
	m_write->getItemPosition(at, &row, &col, &rows, &cols);
	for (QWidget *b : { (QWidget *)m_stickers, (QWidget *)m_send_file, (QWidget *)m_send }) {
		int brow = 0, bcol = 0, brows = 0, bcols = 0;
		m_write->getItemPosition(m_write->indexOf(b), &brow, &bcol, &brows, &bcols);
		if (brow == row)
			return false;
	}
	return true;
}

bool fzn_conversation_view::bubbles() const { return m_bubbles->narrow; }

QRect fzn_conversation_view::bubble_rect(int row) const
{
	QListWidgetItem *item = m_lines->item(row);
	if (!item || !m_bubbles->narrow)
		return QRect();
	QStyleOptionViewItem option;
	option.initFrom(m_lines->viewport());
	option.rect = m_lines->visualItemRect(item);
	option.font = m_lines->font();
	return m_bubbles->bubble(option, m_lines->model()->index(row, 0));
}
