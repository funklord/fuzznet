/*
 * gui/call_people.h -- who is in a call of several, sec 2350: each as their face, or the
 * picture of their camera, with their name and how they are beside it -- speaking, muted, on
 * a bad connection -- and under them, in one line, who is still rung and who is not in it.
 *
 * NO ONE IS MADE LARGE OR MOVED ABOUT as they speak: a tile keeps its place while the same
 * people are in the call, and whoever speaks is shown by their name's ground and in words.
 * Cameras stand as large as the room they are given allows, in rows of the same size; whoever
 * has none is a small tile under them. Where there is room for a part of them only, whoever
 * speaks is among those shown and the rest are counted.
 *
 * It asks the node nothing: the call's bar hands it the people.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_CALL_PEOPLE_H
#define FZN_GUI_CALL_PEOPLE_H

#include "../local/rpc.h"
#include "compact.h"
#include "plain_label.h"
#include "own_way.h"

#include <qtkit/qtkit_announce.h>

#include <QByteArray>
#include <QGridLayout>
#include <QHash>
#include <QImage>
#include <QLabel>
#include <QPixmap>
#include <QResizeEvent>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>
#include <QVector>
#include <QWidget>

#include <functional>
#include <utility>

/* OF WHAT ONE SENDS, PERCENT LOST, from which their connection is said to be bad: a tenth of a
 * voice gone is heard by everybody, however it is filled in. */
#define FZN_CALL_PEOPLE_BAD_PCT 10
/* THE MOST ASKED FOR of one call. */
#define FZN_CALL_PEOPLE_MAX 256
/* THE NAMES SAID of those not in it, before the rest are counted. */
#define FZN_CALL_PEOPLE_NAMED 6

struct fzn_call_person {
	uint16_t from = 0;
	int how = 0;     /* FZN_RPC_HOW_* */
	int lost = (int)FZN_RPC_LOST_UNKNOWN;
	bool mine = false, speaking = false, muted = false, away = false;
	QByteArray key;
	QString name;
	QImage picture;  /* their camera's, null for none */

	bool in() const { return how == FZN_RPC_HOW_IN; }
	bool bad() const { return lost != (int)FZN_RPC_LOST_UNKNOWN && lost >= FZN_CALL_PEOPLE_BAD_PCT; }
};

/* HOW ONE WHO IS IN IT IS, in words, empty where there is nothing to say of them. */
static inline QString fzn_call_person_words(const fzn_call_person &p)
{
	QStringList out;

	if (p.speaking)
		out << QObject::tr("speaking");
	if (p.away)
		out << QObject::tr("on another call");
	if (p.muted)
		out << QObject::tr("muted");
	if (p.bad())
		out << QObject::tr("bad connection");
	return out.join(QStringLiteral(", "));
}

/* WHY ONE IS NOT IN IT, in a word or two. */
static inline QString fzn_call_person_out(int how)
{
	switch (how) {
	case FZN_RPC_HOW_LEFT:
		return QObject::tr("left");
	case FZN_RPC_HOW_DECLINED:
		return QObject::tr("declined");
	case FZN_RPC_HOW_NO_ANSWER:
		return QObject::tr("did not answer");
	case FZN_RPC_HOW_UNREACHED:
		return QObject::tr("not reached");
	case FZN_RPC_HOW_LOST:
		return QObject::tr("connection lost");
	case FZN_RPC_HOW_BUSY:
		return QObject::tr("busy");
	default:
		return QString();
	}
}

class fzn_call_people : public QWidget {
public:
	using face_fn = std::function<QPixmap(const fzn_call_person &of, int px)>;

	explicit fzn_call_people(face_fn face, QWidget *parent = nullptr) : QWidget(parent), m_face(std::move(face))
	{
		auto *col = new QVBoxLayout(this);

		setObjectName(QStringLiteral("call_people"));
		/* NO TALLER THAN ITS ROWS, whatever a page leaves it. */
		setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);
		fzn_no_margins(col);
		m_grid = new QGridLayout;
		col->addLayout(m_grid);
		m_out = fzn_plain_label(this);
		m_out->setObjectName(QStringLiteral("call_people_out"));
		m_out->setWordWrap(true);
		col->addWidget(m_out);
		hide();
	}

	/* THE PEOPLE NOW, in the order they are to stand, in `most` of height; no one hides it. */
	void show_people(const QVector<fzn_call_person> &people, int most)
	{
		QHash<QString, int> now;
		QStringList news;

		/* WHO CAME AND WHO WENT, heard as it is (sec 2450): the tiles alone said it. */
		for (const fzn_call_person &p : people) {
			const QString who = QString::fromLatin1(p.key.toHex()) + QLatin1Char(' ') + p.name;

			/* IN IT FROM ANY OF THEIR DEVICES is in it. */
			if (!p.mine && (p.in() || !now.contains(who)))
				now.insert(who, p.how);
		}
		for (const fzn_call_person &p : people) {
			const QString who = QString::fromLatin1(p.key.toHex()) + QLatin1Char(' ') + p.name, why = fzn_call_person_out(p.how);

			if (p.mine || now.value(who) != p.how || m_was.value(who, p.how) == p.how || (!p.in() && why.isEmpty()))
				continue;
			const QString one = p.in() ? tr("%1 is in the call.").arg(fzn_own_way(p.name)) : tr("%1: %2.").arg(fzn_own_way(p.name), why);

			if (!news.contains(one))
				news << one;
		}
		m_was = now;
		m_people = people;
		m_most = most;
		lay_out();
		qtkit_announce(this, news.join(QLatin1Char(' ')));
		setVisible(!people.isEmpty());
	}

	/* WHAT IT SAYS, a line for each tile and the last for those not in it. */
	QStringList said() const
	{
		QStringList out;

		for (const tile &t : m_tiles)
			if (!t.box->isHidden())
				out << t.words->accessibleName();
		if (!m_out->text().isEmpty())
			out << m_out->text();
		return out;
	}
	/* HOW MANY of the tiles are somebody's camera. */
	int pictures() const { return m_cameras; }
	int columns() const { return m_columns; }

protected:
	void resizeEvent(QResizeEvent *e) override
	{
		QWidget::resizeEvent(e);
		/* AFTER THE PAGE HAS PLACED THIS: rows that change while it does leave it at the height it
		 * had before them. */
		if (e->size().width() != e->oldSize().width())
			QTimer::singleShot(0, this, [this] { lay_out(); });
	}

private:
	struct tile {
		QWidget *box;
		QLabel *face, *words;
		bool camera; /* the face over the words, and not beside them */
	};

	tile make(bool camera)
	{
		tile t;

		t.camera = camera;
		t.box = new QWidget(this);
		auto *in = new QGridLayout(t.box);
		fzn_no_margins(in);
		t.face = fzn_plain_label(t.box);
		t.words = fzn_plain_label(t.box);
		/* AS MUCH OF A NAME AS FITS: no tile is as wide as a name somebody gave themselves. */
		t.words->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
		t.words->setAutoFillBackground(true);
		t.face->setAlignment(Qt::AlignCenter);
		if (camera) {
			t.words->setAlignment(Qt::AlignCenter);
			/* THE WINDOW MAY BE MADE NARROWER than the pictures in it now are. */
			t.face->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
			in->addWidget(t.face, 0, 0);
			in->addWidget(t.words, 1, 0);
		} else {
			in->addWidget(t.face, 0, 0);
			in->addWidget(t.words, 0, 1);
			in->setColumnStretch(1, 1);
			t.words->setIndent(t.words->fontMetrics().averageCharWidth() / 2); /* qtty-allow: half a letter of it, off its ground's edge */
		}
		return t;
	}

	void fill(tile &t, const fzn_call_person &p, int across, int px)
	{
		const QString how = fzn_call_person_words(p);
		const QFontMetrics fm = t.words->fontMetrics();

		if (t.camera) {
			/* ALL OF IT, never a part cut off a face: as large as fits four by three. */
			const QPixmap pm = QPixmap::fromImage(p.picture.scaled(QSize(px, px * 3 / 4), Qt::KeepAspectRatio, Qt::SmoothTransformation));

			t.face->setPixmap(pm);
			/* A LONG NAME IS CUT before how they are is. */
			const int kept = how.isEmpty() ? 0 : fm.horizontalAdvance(tr("%1: %2").arg(QString(), how));
			const QString name = fm.elidedText(p.name, Qt::ElideRight, qMax(4 * fm.averageCharWidth(), across - kept));

			t.words->setText(fm.elidedText(how.isEmpty() ? name : tr("%1: %2").arg(fzn_own_way(name), how), Qt::ElideRight, across));
		} else {
			const int room = qMax(1, across - px - t.box->layout()->spacing() - fm.averageCharWidth());

			t.face->setPixmap(m_face ? m_face(p, px) : QPixmap());
			t.words->setText(fm.elidedText(p.name, Qt::ElideRight, room)
			                 + (how.isEmpty() ? QString() : QLatin1Char('\n') + fm.elidedText(how, Qt::ElideRight, room)));
		}
		/* WHO SPEAKS, in the colours a chosen row has, which every theme makes readable. */
		t.words->setBackgroundRole(p.speaking ? QPalette::Highlight : QPalette::Window);
		t.words->setForegroundRole(p.speaking ? QPalette::HighlightedText : QPalette::WindowText);
		const QString all = how.isEmpty() ? p.name : tr("%1: %2").arg(fzn_own_way(p.name), how);
		/* ON THE WORDS, which are cut: on the tile as well, each was read twice. */
		t.words->setAccessibleName(all);
		t.box->setToolTip(fzn_plain_tip(all));
	}

	/* `n` CAMERAS IN `across` BY `most`: the columns that leave each the largest, and how wide. */
	static int cameras_wide(int n, int across, int most, int words, int gap, int *columns)
	{
		int best = 0;

		*columns = 1;
		for (int cols = 1; cols <= n; cols++) {
			const int rows = (n + cols - 1) / cols;
			const int w = qMin((across - (cols - 1) * gap) / cols, (most / rows - words - 2 * gap) * 4 / 3);

			if (w > best) {
				best = w;
				*columns = cols;
			}
		}
		return best;
	}

	void lay_out()
	{
		QVector<const fzn_call_person *> cameras, faces;
		QStringList ringing, out;
		int n_out = 0, n_ringing = 0;

		for (const fzn_call_person &p : m_people) {
			if (p.in())
				(p.picture.isNull() ? faces : cameras).append(&p);
			else if (p.how == FZN_RPC_HOW_RINGING && ++n_ringing <= FZN_CALL_PEOPLE_NAMED)
				ringing << p.name;
			else if (p.how != FZN_RPC_HOW_RINGING && ++n_out <= FZN_CALL_PEOPLE_NAMED) {
				const QString why = fzn_call_person_out(p.how);

				out << (why.isEmpty() ? p.name : tr("%1 (%2)").arg(fzn_own_way(p.name), why));
			}
		}
		const QFontMetrics fm = fontMetrics();
		const int gap = qMax(0, m_grid->spacing()), across = qMax(1, width());
		const int face = 2 * fm.height(), each = face + 15 * fm.averageCharWidth() + gap;
		const int cols = qBound(1, (across + gap) / (each + gap), qMax(1, (int)faces.size()));
		const int rows = ((int)faces.size() + cols - 1) / cols;
		/* THE CAMERAS FIRST, and the faces in what is left, a row of them at the least. */
		int camera_cols = 1, camera_px = 0;

		if (!cameras.isEmpty()) {
			for (int keep = faces.isEmpty() ? 0 : qMin(rows, 2); keep >= 0 && camera_px < 4 * face; keep--) {
				/* TWO ROWS OF FACES, or one where that leaves the cameras little. */
				if (!keep && !faces.isEmpty())
					break;
				camera_px = qMin(cameras_wide((int)cameras.size(), across, qMax(1, m_most - keep * (face + gap)), fm.height(),
				                              gap, &camera_cols),
				                 cameras[0]->picture.width());
			}
			/* TOO SMALL TO SEE ANYTHING IN: faces, then. */
			if (camera_px < face * 3 / 2) {
				faces = cameras + faces;
				cameras.clear();
				camera_px = 0;
			}
		}
		const int camera_rows = cameras.isEmpty() ? 0 : ((int)cameras.size() + camera_cols - 1) / camera_cols;
		const int left = m_most - camera_rows * (camera_px * 3 / 4 + fm.height() + 2 * gap);
		const int fit = cols * qMax(1, left / (face + gap));
		int more = 0;

		if (faces.size() > fit) {
			QVector<const fzn_call_person *> shown;

			/* WHOEVER SPEAKS IS AMONG THEM, each in the order they stand in. */
			int speaking = 0;
			for (const fzn_call_person *p : faces)
				speaking += p->speaking;
			int quiet = qMax(0, fit - speaking);
			for (const fzn_call_person *p : faces)
				if (shown.size() < fit && (p->speaking || quiet-- > 0))
					shown << p;
			more = (int)(faces.size() - shown.size());
			faces = shown;
		}
		place(cameras, faces, camera_cols, cols, camera_px, face, across, gap);

		QStringList words;
		if (more)
			words << tr("And %n more in the call.", nullptr, more);
		if (n_ringing > FZN_CALL_PEOPLE_NAMED)
			ringing << tr("%n more", nullptr, n_ringing - FZN_CALL_PEOPLE_NAMED);
		if (!ringing.isEmpty())
			words << tr("Ringing: %1.").arg(fzn_own_ways(ringing).join(QStringLiteral(", ")));
		if (n_out > FZN_CALL_PEOPLE_NAMED)
			out << tr("%n more", nullptr, n_out - FZN_CALL_PEOPLE_NAMED);
		if (!out.isEmpty())
			words << tr("Not in the call: %1.").arg(fzn_own_ways(out).join(QStringLiteral(", ")));
		m_out->setText(words.join(QLatin1Char(' ')));
		m_out->setVisible(!words.isEmpty());
	}

	/* THE TILES THERE ARE, filled again; made anew only where their number or their rows changed. */
	void place(const QVector<const fzn_call_person *> &cameras, const QVector<const fzn_call_person *> &faces, int camera_cols,
	           int cols, int camera_px, int face, int across, int gap)
	{
		const int total = (int)(cameras.size() + faces.size());
		/* ONE GRID FOR BOTH, each tile over as many of its columns as makes them even. */
		const int whole = camera_cols * cols;

		if (total != m_tiles.size() || cameras.size() != m_cameras || cols != m_columns || camera_cols != m_camera_columns) {
			for (const tile &t : m_tiles) {
				m_grid->removeWidget(t.box);
				t.box->hide();
				t.box->deleteLater();
			}
			m_tiles.clear();
			for (int i = 0; i < m_grid->columnCount(); i++)
				m_grid->setColumnStretch(i, 0);
			for (int i = 0; i < whole; i++)
				m_grid->setColumnStretch(i, 1);
			const int under = cameras.isEmpty() ? 0 : ((int)cameras.size() + camera_cols - 1) / camera_cols;
			for (int i = 0; i < total; i++) {
				const bool camera = i < cameras.size();
				const int at = camera ? i : i - (int)cameras.size(), of = camera ? camera_cols : cols;
				const tile t = make(camera);

				m_tiles.append(t);
				m_grid->addWidget(t.box, (camera ? 0 : under) + at / of, at % of * (whole / of), 1, whole / of);
				t.box->show();
			}
			m_cameras = (int)cameras.size();
			m_columns = cols;
			m_camera_columns = camera_cols;
		}
		for (int i = 0; i < total; i++) {
			const bool camera = i < m_cameras;
			const int of = camera ? camera_cols : cols;

			fill(m_tiles[i], *(camera ? cameras[i] : faces[i - m_cameras]), (across - (of - 1) * gap) / of, camera ? camera_px : face);
		}
	}

	face_fn m_face;
	QHash<QString, int> m_was; /* how each was at the last look */
	QVector<fzn_call_person> m_people;
	QVector<tile> m_tiles;
	QGridLayout *m_grid;
	QLabel *m_out;
	int m_most = 0, m_cameras = 0, m_columns = 0, m_camera_columns = 0;
};

#endif /* FZN_GUI_CALL_PEOPLE_H */
