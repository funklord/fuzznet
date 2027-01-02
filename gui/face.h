/*
 * gui/face.h -- a person as every view shows them, sec 2225: the picture they chose, in a
 * circle, or the initial of their name on a colour of their key where there is none (sec 1264).
 *
 * `fzn_faces` is held by a view. `look` asks the node which pictures it has and reads those not
 * here yet, off the window's thread (ask_aside.h), at most once in half a minute however often
 * the view refreshes; `picture_event` asks at once, for a host told `event picture`. When
 * something changed the view is called to draw again. A picture's bytes are held once in the
 * program, by their hash, for as long as a view has the person.
 *
 * WHAT A STRANGER CALLS THEMSELVES, sec 2267, comes with the pictures: `called` says it of a
 * person in a group who is no contact, as `~Anna`, so that no one's own word is read as a
 * contact's name; where two in one's groups say the same, the key's first digits follow.
 *
 * SOMEBODY ELSE CHOSE THESE PICTURES: they are decoded by picture_load.h alone, and one of more
 * than 512 by 512, that moves, or that is damaged is not drawn at all.
 *
 * Header-only, with no Q_OBJECT and therefore no moc.
 */
#ifndef FZN_GUI_FACE_H
#define FZN_GUI_FACE_H

#include "ask_aside.h"
#include "contrast.h"
#include "picture_load.h"

#include <qtkit/qtkit_contrast.h>
#include <qtkit/qtkit_style.h>

#include <QBuffer>
#include <QByteArray>
#include <QColor>
#include <QColorSpace>
#include <QElapsedTimer>
#include <QFont>
#include <QFontMetrics>
#include <QHash>
#include <QIcon>
#include <QImage>
#include <QImageWriter>
#include <QListWidget>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QPixmap>
#include <QPixmapCache>
#include <QString>

#include <functional>
#include <memory>
#include <utility>
#include <vector>

/* A picture as it is chosen: its side, and how long the node's list is trusted. */
#define FZN_FACE_SIDE 256
#define FZN_FACE_LOOK_MS 30000
/* The most pixels drawn of one that came from somebody. */
#define FZN_FACE_PIXELS_MAX (512ull * 512ull)

/* THE GROUND OF AN INITIAL: a hue of the key, two contacts sharing a name looking different
 * (sec 1496), or of the name where there is no key, darkened until white on it reads. */
static inline QColor fzn_face_colour(const QString &name, const QByteArray &key)
{
	uint32_t h = 2166136261u;

	if (key.size() == 32) {
		h = (uint32_t)(uint8_t)key[0] << 8 | (uint8_t)key[1];
	} else {
		/* FNV-1a, the same at every run, where qHash is seeded for each. */
		for (const QChar ch : name.toCaseFolded())
			h = (h ^ ch.unicode()) * 16777619u;
	}
	return qtkit_readable(QColor::fromHsl((int)(h % 360u), 150, 100), Qt::white);
}

/* WHAT IS DRAWN OF A NAME: its first letter, whole where it takes two units of UTF-16. */
static inline QString fzn_face_initial(const QString &name)
{
	const QString said = name.trimmed();

	return said.left(said.size() > 1 && said.at(0).isHighSurrogate() ? 2 : 1).toUpper();
}

/* HOW LARGE A FACE STANDS IN A LIST'S ROW: no taller than its words make it with a mouse, and
 * under a finger, whose rows are 48 px, twice that or 40, whatever size the words are. */
static inline int fzn_face_row_px(const QFontMetrics &fm, bool finger)
{
	return finger ? qMax(fm.height(), qMin(2 * fm.height(), 38)) + 2 : fm.height() + 2;
}

/* THE SQUARE IN THE MIDDLE of `from`, `side` pixels of it. */
static inline QImage fzn_face_square(const QImage &from, int side)
{
	const int s = qMin(from.width(), from.height());
	const QImage mid = from.copy((from.width() - s) / 2, (from.height() - s) / 2, s, s);

	return s == side ? mid : mid.scaled(side, side, Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
}

/* `bytes` as a picture to draw, null where they are none or are refused. */
static inline QImage fzn_face_read(const QByteArray &bytes)
{
	if (bytes.isEmpty())
		return QImage();
	const fzn_picture_got got = fzn_picture_read(bytes, QSize(2 * FZN_FACE_SIDE, 2 * FZN_FACE_SIDE), FZN_FACE_PIXELS_MAX);

	return got.said == FZN_PICTURE_WELL && !got.moves ? got.image : QImage();
}

/* THE ONE DRAWING every view uses: `px` across, sharp at `dpr`. With no picture and no name, a
 * head and shoulders. */
static inline QPixmap fzn_face_draw(const QImage &picture, const QString &name, const QByteArray &key, int px, qreal dpr)
{
	const int side = qMax(1, qRound(px * dpr));
	const QRectF all(0, 0, side, side);
	QPixmap pm(side, side);
	QPainterPath circle;

	pm.fill(Qt::transparent);
	QPainter p(&pm);
	p.setRenderHint(QPainter::Antialiasing);
	p.setPen(Qt::NoPen);
	circle.addEllipse(all);
	if (!picture.isNull()) {
		p.fillPath(circle, QBrush(fzn_face_square(picture, side)));
	} else {
		const QString initial = fzn_face_initial(name);

		p.fillPath(circle, fzn_face_colour(name, key));
		if (initial.isEmpty()) {
			p.setClipPath(circle);
			p.setBrush(Qt::white);
			p.drawEllipse(QRectF(side * 0.32, side * 0.18, side * 0.36, side * 0.36));
			p.drawEllipse(QRectF(side * 0.17, side * 0.60, side * 0.66, side * 0.66));
		} else {
			QFont f;

			f.setBold(true);
			f.setPixelSize(qMax(1, side / 2));
			p.setFont(f);
			p.setPen(Qt::white);
			p.drawText(all, Qt::AlignCenter, initial);
		}
	}
	p.end();
	pm.setDevicePixelRatio(dpr);
	return pm;
}

/* A GROUP'S MARK beside faces, sec 1245: two heads, in the text's own colour. */
static inline QIcon fzn_face_group(const QPalette &pal, int px, qreal dpr)
{
	QPixmap pm(qRound(px * dpr), qRound(px * dpr));
	pm.fill(Qt::transparent);
	QPainter p(&pm);
	p.scale(pm.width() / 16.0, pm.height() / 16.0);
	p.setRenderHint(QPainter::Antialiasing, true);
	p.setPen(Qt::NoPen);
	p.setBrush(pal.color(QPalette::Text));
	p.drawEllipse(QRectF(1, 2, 6, 6));
	p.drawEllipse(QRectF(9, 2, 6, 6));
	p.drawRoundedRect(QRectF(0, 9, 8, 6), 2, 2);
	p.drawRoundedRect(QRectF(8, 9, 8, 6), 2, 2);
	p.end();
	pm.setDevicePixelRatio(dpr);
	return QIcon(pm);
}

/* A PICTURE MADE READY TO BE SOMEBODY'S, from a file's bytes: the square in its middle, at most
 * 256 a side and never enlarged, drawn anew so that nothing the file said beside its pixels --
 * where it was taken among it -- goes along; as a PNG where that is small enough, else as the
 * best JPEG that is. Empty where the bytes are no picture. Any thread's. */
static inline QByteArray fzn_face_made(const QByteArray &file, size_t most = FZN_RPC_PICTURE_MAX)
{
	/* A LONG ONE keeps enough across its short side. */
	QImage from = fzn_picture_read(file, QSize(2048, 2048), 0, true).image;

	if (from.isNull())
		return QByteArray();
	if (from.colorSpace().isValid() && from.colorSpace() != QColorSpace(QColorSpace::SRgb))
		from.convertToColorSpace(QColorSpace(QColorSpace::SRgb));
	const int side = qMin(FZN_FACE_SIDE, qMin(from.width(), from.height()));
	QImage out(side, side, QImage::Format_RGB32);

	out.fill(Qt::white); /* under what is transparent */
	{
		QPainter p(&out);

		p.drawImage(0, 0, fzn_face_square(from.convertToFormat(QImage::Format_ARGB32_Premultiplied), side));
	}
	for (int quality = 100; quality >= 10; quality -= 10) {
		QByteArray bytes;
		QBuffer to(&bytes);
		QImageWriter writer(&to, quality == 100 ? "png" : "jpeg");

		if (quality < 100)
			writer.setQuality(quality);
		if (to.open(QIODevice::WriteOnly) && writer.write(out) && (size_t)bytes.size() <= most)
			return bytes;
	}
	return QByteArray();
}

class fzn_faces {
public:
	/* `changed` is called on the window's thread, never from within `look`. */
	fzn_faces(QObject *view, fzn_notebook_view_ask_t ask, void *ask_ctx, std::function<void()> changed)
	    : m_aside(view, ask, ask_ctx), m_changed(std::move(changed))
	{
		fzn_gui_rpc r;

		/* NOT ON A CALLBACK THAT CARRIES LINES: a picture is asked for in binary alone. */
		fzn_gui_rpc_init(&r, ask, ask_ctx);
		m_socket = r.c.node_socket[0] != 0;
	}
	/* A test's node, called on a thread of its own. */
	void answer_binary(fzn_rpc_binary_answer_t answer, void *ctx)
	{
		m_answer = answer;
		m_answer_ctx = ctx;
	}

	/* What puts a client of the caller's on the same test's node. */
	std::function<void(fzn_gui_rpc *)> point() const
	{
		return [answer = m_answer, ctx = m_answer_ctx](fzn_gui_rpc *rpc) {
			if (answer) {
				rpc->c.binary_answer = answer;
				rpc->c.binary_ctx = ctx;
			}
		};
	}

	void look()
	{
		if (!m_asked.isValid() || m_asked.elapsed() >= FZN_FACE_LOOK_MS)
			picture_event();
	}
	void picture_event()
	{
		if (!can_ask())
			return;
		if (m_aside.busy()) {
			m_again = true;
			return;
		}
		m_asked.start();
		ask();
	}
	/* Whether the node has been asked and knows of pictures, so that one can be chosen. */
	bool known() const { return m_known; }
	bool can_ask() const { return m_socket || m_answer; }
	bool has(const QByteArray &key) const { return m_of.contains(key); }
	QByteArray bytes(const QByteArray &key) const
	{
		const auto it = m_of.constFind(key);

		return it == m_of.constEnd() ? QByteArray() : *it->bytes;
	}
	/* WHAT THE PERSON OF `key` CALLS THEMSELVES, apart from a contact's name; empty for one who
	 * said nothing. */
	QString called(const QByteArray &key) const
	{
		const QString name = m_called.value(key);

		if (name.isEmpty())
			return QString();
		for (auto it = m_called.constBegin(); it != m_called.constEnd(); ++it)
			if (it.key() != key && it.key() != own() && it->compare(name, Qt::CaseInsensitive) == 0)
				return QStringLiteral("~%1 (%2)").arg(name, QString::fromLatin1(key.left(2).toHex()));
		return QLatin1Char('~') + name;
	}
	/* What they call themselves, bare, as a name to give them; empty where they said nothing. */
	QString called_by(const QByteArray &key) const { return m_called.value(key); }
	/* The same of the key whose first digits `writer` is, as a group's line names one who is no
	 * contact; `writer` itself where it is none, or its person said nothing. */
	QString writer(const QString &writer) const
	{
		if (writer.size() != 16)
			return writer;
		for (auto it = m_called.constBegin(); it != m_called.constEnd(); ++it)
			if (it.key() != own() && QLatin1String(it.key().left(8).toHex()) == writer)
				return called(it.key());
		return writer;
	}
	/* What this user calls themselves, as the node has it, and whether it can say. */
	QString my_name() const { return m_called.value(own()); }
	bool names_known() const { return m_names_known; }
	/* Another number whenever a name changed. */
	unsigned names_drawn() const { return m_names; }

	/* This user's own, by the key of no one. */
	static QByteArray own() { return QByteArray(32, '\0'); }

	QPixmap face(const QString &name, const QByteArray &key, int px, qreal dpr) const
	{
		const auto it = m_of.constFind(key);
		const QString of = it != m_of.constEnd() ? QString::fromLatin1(it->hash.toHex())
		                                         : fzn_face_initial(name) + fzn_face_colour(name, key).name();
		const QString at = QStringLiteral("fzn-face %1 %2 %3").arg(of).arg(px).arg(dpr);
		QPixmap pm;

		if (QPixmapCache::find(at, &pm))
			return pm;
		pm = fzn_face_draw(it == m_of.constEnd() ? QImage() : fzn_face_read(*it->bytes), name, key, px, dpr);
		QPixmapCache::insert(at, pm);
		return pm;
	}
	/* The same as a row's icon, not tinted where the row is chosen. */
	QIcon icon(const QString &name, const QByteArray &key, int px, qreal dpr) const
	{
		const QPixmap pm = face(name, key, px, dpr);
		QIcon icon(pm);

		icon.addPixmap(pm, QIcon::Selected);
		return icon;
	}
	/* A GROUP'S, sec 2265: the picture an admin gave it, or the mark of a group. */
	QIcon group_icon(const QByteArray &id, const QPalette &pal, int px, qreal dpr) const
	{
		return has(id) ? icon(QString(), id, px, dpr) : fzn_face_group(pal, px, dpr);
	}
	/* A LIST'S ROWS, each with the face said of it, or the group's by its id; the rows are left as
	 * they are, and one nothing was said of has none. */
	static void of_row(QListWidgetItem *item, const QString &name, const QByteArray &key, bool group = false)
	{
		item->setData(ROLE_FACE_KEY, key);
		item->setData(ROLE_FACE_NAME, name);
		item->setData(ROLE_FACE_GROUP, group);
	}
	void on_rows(QListWidget *list) const
	{
		const int px = fzn_face_row_px(list->fontMetrics(), qtkit_touch());
		const qreal dpr = list->devicePixelRatioF();

		list->setIconSize(QSize(px, px));
		for (int i = 0; i < list->count(); i++) {
			QListWidgetItem *item = list->item(i);

			if (item->data(ROLE_FACE_GROUP).toBool())
				item->setIcon(group_icon(item->data(ROLE_FACE_KEY).toByteArray(), list->palette(), px, dpr));
			else if (item->data(ROLE_FACE_KEY).isValid())
				item->setIcon(icon(item->data(ROLE_FACE_NAME).toString(), item->data(ROLE_FACE_KEY).toByteArray(), px, dpr));
		}
	}

private:
	/* A row's own data, past what the views keep there. */
	static constexpr int ROLE_FACE_KEY = Qt::UserRole + 40;
	static constexpr int ROLE_FACE_NAME = ROLE_FACE_KEY + 1;
	static constexpr int ROLE_FACE_GROUP = ROLE_FACE_KEY + 2;
	struct held {
		QByteArray hash;
		std::shared_ptr<const QByteArray> bytes;
	};
	struct found {
		int rc = FZN_RPC_ERR_SEND_FAILED;
		QHash<QByteArray, QByteArray> hash; /* by key */
		QHash<QByteArray, QByteArray> bytes; /* by hash */
		int names_rc = FZN_RPC_ERR_SEND_FAILED;
		QHash<QByteArray, QString> called; /* by key */
	};

	/* EVERY VIEW'S PICTURES BY HASH, the window's thread's alone. */
	static QHash<QByteArray, std::weak_ptr<const QByteArray>> &here()
	{
		static QHash<QByteArray, std::weak_ptr<const QByteArray>> all;

		return all;
	}

	void ask()
	{
		QHash<QByteArray, bool> have;
		const auto pointed = point();

		for (auto it = here().begin(); it != here().end();) {
			if (it->expired()) {
				it = here().erase(it);
			} else {
				have.insert(it.key(), true);
				++it;
			}
		}
		(void)m_aside.start([this, have, pointed](fzn_gui_rpc *rpc) -> std::function<void()> {
			auto got = std::make_shared<found>();
			std::vector<fzn_rpc_picture_row_t> rows;
			QByteArray room((int)FZN_RPC_PICTURE_MAX, '\0');

			pointed(rpc);
			got->rc = fzn_gui_every(rows, [rpc](fzn_rpc_picture_row_t *r, size_t cap, size_t *n) {
				return fzn_rpc_picture_list(&rpc->c, r, cap, n);
			});
			for (const fzn_rpc_picture_row_t &r : rows) {
				const QByteArray key((const char *)r.key, 32), hash((const char *)r.hash, 32);
				size_t len = 0;

				if (!have.contains(hash) && !got->bytes.contains(hash)) {
					if (fzn_rpc_picture_get(&rpc->c, r.key, (uint8_t *)room.data(), (size_t)room.size(), &len)
					            != FZN_RPC_OK
					    || !len)
						continue;
					got->bytes.insert(hash, QByteArray(room.constData(), (int)len));
				}
				got->hash.insert(key, hash);
			}
			std::vector<fzn_rpc_name_row_t> names;

			got->names_rc = fzn_gui_every(names, [rpc](fzn_rpc_name_row_t *r, size_t cap, size_t *n) {
				return fzn_rpc_name_list(&rpc->c, r, cap, n);
			});
			for (const fzn_rpc_name_row_t &r : names)
				got->called.insert(QByteArray((const char *)r.key, 32), QString::fromUtf8(r.name));
			return [this, got]() { land(*got); };
		});
	}
	void land(const found &got)
	{
		QHash<QByteArray, held> now;
		bool changed = false;

		if (got.rc == FZN_RPC_OK) {
			for (auto it = got.hash.constBegin(); it != got.hash.constEnd(); ++it) {
				std::shared_ptr<const QByteArray> bytes = here().value(it.value()).lock();

				if (!bytes && got.bytes.contains(it.value())) {
					bytes = std::make_shared<const QByteArray>(got.bytes.value(it.value()));
					here().insert(it.value(), bytes);
				}
				/* LET GO MEANWHILE by the view that had it: read next time. */
				if (bytes)
					now.insert(it.key(), { it.value(), bytes });
				else
					m_again = true;
				changed = changed || (bytes && m_of.value(it.key()).hash != it.value());
			}
			changed = changed || now.size() != m_of.size() || !m_known;
			m_of = now;
			m_known = true;
		}
		if (got.names_rc == FZN_RPC_OK && (got.called != m_called || !m_names_known)) {
			changed = changed || got.called != m_called || !m_names_known;
			if (got.called != m_called)
				m_names++;
			m_called = got.called;
			m_names_known = true;
		}
		if (m_again) {
			m_again = false;
			ask();
		}
		if (changed && m_changed)
			m_changed();
	}

	fzn_ask_aside m_aside;
	std::function<void()> m_changed;
	fzn_rpc_binary_answer_t m_answer = nullptr;
	void *m_answer_ctx = nullptr;
	bool m_socket = false, m_again = false, m_known = false, m_names_known = false;
	unsigned m_names = 0;
	QHash<QByteArray, QString> m_called; /* by the person's key */
	QElapsedTimer m_asked;
	QHash<QByteArray, held> m_of; /* by the person's key */
};

#endif /* FZN_GUI_FACE_H */
