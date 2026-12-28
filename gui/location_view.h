/*
 * Where the people sharing a position with this user are, as a widget other
 * software hosts, sec 1109 -- the register's "a location view" (sec 1070),
 * the Nearby screen every consumer showing positions was writing alone.
 *
 * THIS HOST FIRST: whether it samples its own position, from where and how
 * often, or why it stopped -- the comparison the node keeps for exactly this.
 * THEN EACH CONTACT'S NEWEST FIX: where, how sure (the accuracy, a coarse fix
 * said so), how old, and from this host's own newest fix how far and which
 * way -- a bearing only where the two fixes' accuracy leaves it meaning
 * something (location/geo.h decides).
 *
 * WHAT A PERSON DOES: ask a contact for its position now, and grant or take
 * back this user's own position to them. Through the typed client on the
 * host's ask callback (`rpc_ask.h`), as the other views are. The clock is the
 * host's to set, so a test fixes "now". NO Q_OBJECT AND THEREFORE NO moc.
 *
 * AND ONE'S OWN DEVICES, above the people and apart from them, sec 2190: somebody who has lost a
 * phone looks for it on a map first. Each machine of the estate but this one, with where it was,
 * how sure and how long ago, how far and which way, and what finds it: a map, making it ring, and
 * marking it lost (sec 2183, sec 1831), as the estate's own list does them, which this view keeps
 * one of, unseen, for the devices and those acts. WHERE NONE IS HELD THAT IS SAID, AND WHY: a
 * device keeps its position only where it was told to, so its menu lets it, saying what that does;
 * and one that is off answers nobody, so this device may be told to ask while they still can.
 *
 * WHAT A HOST'S OTHER WIDGETS DRAW, sec 1197, from fuzzypickles' list of
 * what its Nearby page did and this did not (inbox 20261117T0122Z): a
 * contact's badge -- an arrow and a distance while the fix is fresh, its
 * age once it is not, so a stale distance is never shown as current -- and
 * whether it is stale, for a list to dim it. A contact's place as a map
 * link, the bearing in degrees beside its compass word, asking again too
 * soon said with when it was last asked, and a host with no fix of its own
 * told why no distance shows and that the map works without one.
 */

#ifndef FZN_GUI_LOCATION_VIEW_H
#define FZN_GUI_LOCATION_VIEW_H

#include "notebook_view.h"

#include <QHash>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QWidget>

#include <functional>

#include <stdint.h>

struct fzn_gui_rpc;
class QComboBox;
class fzn_compass_rose;
class fzn_heading_feed;
class QHideEvent;
class QLabel;
class QPushButton;
class QResizeEvent;
class QShowEvent;
class QTableWidget;

/* A FIX THIS OLD IS SHOWN BY ITS AGE, not its distance: five minutes, as
 * fuzzypickles' badge had it. */
#define FZN_LOCATION_VIEW_FRESH_S 300u
/* ASKING A CONTACT AGAIN within this is said, with when it was asked. */
#define FZN_LOCATION_VIEW_ASK_GAP_S 5u
/* HOW LONG AN ASKED CONTACT's ANSWER IS WAITED FOR before its row says
 * nothing came, sec 2016: a round. */
#define FZN_LOCATION_VIEW_ANSWER_S 60u

class fzn_location_view : public QWidget {
public:
	fzn_location_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_location_view() override;

	/* Ask for this host's sampling, its own newest fix and every contact's,
	 * and show them. Whether the node answered. */
	bool refresh();

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	void select(int row);
	bool fetch();
	bool share(bool on);
	/* THE PRECISION a grant gives (a fzn_rpc_location_precision_t): chosen
	 * before sharing, and read back from what this host grants the contact
	 * chosen, sec 1119. */
	void set_precision(int precision);
	int precision() const;

	/* HOW LONG FIXES ARE KEPT ON THIS HOST, sec 1610 -- fuzzypickles'
	 * 20261202T1426Z: location is on by default, the most sensitive thing
	 * kept, and nothing here said for how long or offered less. A choice
	 * of the default (as many as there is room for), a day or a week,
	 * this user's fixes and contacts' together, written as sec 1609's rule
	 * (fzn_rpc_location_keep_set); 0 is the default. `keep` is the choice
	 * as of the last refresh, and `keep_said` the line under it: what is
	 * kept, and any other rule in force, the estate's included. */
	bool set_keep(uint32_t age_s);
	uint32_t keep() const;
	QString keep_said() const;

	/* The clock, seconds since 1970; 0 reads the system's. */
	void set_now(uint32_t utc_s);

	/* A CONTACT'S BADGE, by name, for another widget beside the name: an
	 * arrow and the distance while the fix is fresh (FZN_LOCATION_VIEW_FRESH_S),
	 * "here" within its accuracy, the age once it is stale or this host has
	 * no fix of its own; empty for a contact whose position does not reach
	 * this host. As of the last refresh. */
	QString badge_for(const QString &name) const;
	/* Whether that badge is an age rather than a distance; never for an
	 * empty one, which has nothing to dim. */
	bool badge_is_stale(const QString &name) const;
	/* Where a contact is, as a map opens it: geo: on Android, OpenStreetMap
	 * elsewhere. Empty for no fix. */
	QUrl map_url(const QString &name) const;
	bool show_on_map();
	/* WHAT OPENS A MAP, sec 1233: QDesktopServices by default; a host or a
	 * test may give its own, which says whether it opened one. */
	void set_map_opener(std::function<bool(const QUrl &)> open);
	/* THE PLATFORM'S OWN REASON its positions are not taken -- the phone
	 * does not allow it, or its location is off -- asked of the host where
	 * this user's position is not being taken, as a connection page asks
	 * (fuzzypickles' Android walk, item 13). Empty, or none set, leaves
	 * the node's words. */
	void set_platform_reason(std::function<QString()> reason);

	/* THE CONTACT CHOSEN, by name, or empty, sec 1233 -- and told when it
	 * changes, not on every refresh, for a host driving something beside
	 * the view (fuzzypickles' rose, 1135Z). */
	QString chosen() const;
	void on_chosen(std::function<void(const QString &name)> told);
	/* THE BEARING TO `name` from this host's fix, degrees from north, and
	 * the distance in metres when `metres` is given: 1 where a bearing
	 * means something -- both fresh, and farther apart than they are
	 * unsure -- else 0. */
	bool bearing_to(const QString &name, double *deg, double *metres = nullptr) const;
	/* Whether the compass is being read now: while shown, with the
	 * application active, and only where there is one. */
	bool heading_running() const;

	/* WHICH WAY THE DEVICE FACES, sec 1211: degrees clockwise from north,
	 * from its compass where the build has Qt Sensors and else from the
	 * host. The compass rose turns with it and points at the contact
	 * chosen, and the badges' arrows point as the device is held.
	 * Cleared, both are north-up. */
	void set_heading(double deg);
	void clear_heading();
	const fzn_compass_rose *rose() const { return m_rose; }

	/* ONE'S OWN DEVICES, sec 2190. Each by its machine (host/machine's 16 hex digits, or its
	 * peer's first 16) or one of its peers' keys: chosen, and what is done with the one chosen,
	 * public because a headless test cannot click. `show_device` is for a program whose own list
	 * of devices opens the map there (fzn_estate_tree::on_map): it is chosen once it is read. */
	void show_device(const QString &machine_or_peer);
	QString chosen_device() const;
	bool device_on_map();
	bool ring_device(bool on);
	/* WHETHER IT KEEPS ITS POSITION, set there through the estate's settings: its own devices may
	 * ask it for that, and nobody else but whom this user shares it with. */
	bool keep_device(bool on);
	/* EVERY OWN DEVICE ASKED where it is, now; and those that keep their position asked every
	 * five minutes by this one, so that where one was is held here once it is lost. */
	bool ask_devices(bool by_hand = true);
	bool choose_follow_own(bool on);
	bool follows_own() const;
	/* The devices as shown, each row as `rows` gives a person's; what is said of the one chosen;
	 * whether anything of theirs is still being asked; and the menu of the one chosen in words. */
	QStringList devices() const;
	QString device_said() const;
	bool devices_busy() const;
	/* WHAT IS READ AGAIN BY ITSELF is read off the window's thread; the program's ask is called on
	 * the window's all the same, unless it says that others may call it (gui/ask_aside.h). */
	void ask_from_threads(bool safe);
	/* AT A PHONE'S WIDTH one of the two is shown, the devices or the people, with a button for
	 * each above: whether it is the devices. */
	void show_part(bool the_devices);
	bool shows_devices() const;
	QStringList device_actions() const;

	/* WHERE THIS DEVICE'S OWN POSITION IS STOPPED, sec 2197: the choices opened at the one that
	 * keeps it, for fzn_place_notice's press. */
	void show_own_choices();

	/* WHAT IS ON SCREEN: this host's line, each row as its cells joined by
	 * " | ", and the status line. */
	QString own() const;
	QStringList rows() const;
	QString status() const;

protected:
	/* A PHONE'S WIDTH, sec 1197: under 400 pixels the place in degrees and
	 * how sure it is are hidden; who, when and how far stay. */
	void resizeEvent(QResizeEvent *event) override;
	/* THE COMPASS READ ONLY WHILE ON SCREEN, sec 1233. */
	void showEvent(QShowEvent *event) override;
	void hideEvent(QHideEvent *event) override;

private:
	struct fzn_gui_rpc *m_rpc;
	uint32_t m_now;
	/* As of the last refresh: each contact's newest fix by name, and this
	 * host's own, if it has one. */
	struct fix {
		int32_t lat_e7, lon_e7;
		uint32_t utc_s, sure_m;
	};
	QHash<QString, fix> m_fixes;
	fix m_mine;
	bool m_have_mine;
	/* THIS HOST'S LINE about the words that say how old its position is, and whether the node
	 * answered the last time it was asked. */
	QString m_own_before, m_own_after;
	bool m_silent = false;
	/* When each contact was last asked, for "too soon" (FZN_LOCATION_VIEW_ASK_GAP_S). */
	QHash<QString, uint32_t> m_asked;
	uint32_t now() const;
	/* WHY NO POSITION SHOWS for a contact, sec 2016: not asked yet, asked
	 * and waiting, or asked and nothing came. */
	QString no_fix_words(const QString &name) const;
	void say_no_fix(int row);
	/* Whether the node asks every contact, as of the last refresh. */
	bool m_following = false;
	QPushButton *m_map;
	fzn_compass_rose *m_rose;
	fzn_heading_feed *m_feed;
	bool m_have_heading = false;
	double m_heading = 0.0;
	void feed_track();
	std::function<bool(const QUrl &)> m_open_map;
	std::function<QString()> m_platform_reason;
	std::function<void(const QString &)> m_on_chosen;
	QString m_chosen_told;
	/* THE ONE CHOSEN, NOT IN THE LAST REFILL, sec 2025: chosen again when
	 * it is back, and nobody chosen for the person meanwhile. */
	QString m_lost_choice;

	QLabel *m_own;
	QTableWidget *m_table;
	/* A refresh waits while a finger is down on the table (sec 1989). */
	class qtkit_refill *m_refill = nullptr;
	QPushButton *m_fetch;
	QPushButton *m_share;
	QPushButton *m_unshare;
	QComboBox *m_precision;
	QComboBox *m_keep;
	QLabel *m_keep_said;
	uint32_t m_keep_s = 0;
	void keep_show();
	QPushButton *m_refresh;
	QLabel *m_status;
	/* THIS DEVICE'S POSITION AND WHAT IS SHARED BY ITSELF, sec 1705: the
	 * location settings as controls under "More choices". */
	/* ONE'S OWN DEVICES, sec 2190: the estate's list unseen, each machine as shown, the newest
	 * position held of each peer by its key or the start of it. */
	struct device {
		QString machine, name;
		QStringList peers;
		bool lost = false, placed = false, apart = false; /* apart: of a machine by its own word alone */
		int keeps = -1;
		fix at{};
		bool coarse = false;
	};
	class fzn_estate_tree *m_estate;
	class fzn_ask_aside *m_aside;
	QWidget *m_device_part;
	/* WHICH OF THE TWO a phone shows, and what is the people's. */
	QWidget *m_which;
	QPushButton *m_which_devices, *m_which_people;
	QList<QWidget *> m_of_people;
	int m_part = -1; /* 1 the devices, 0 the people, -1 not settled yet */
	void lay_parts();
	QLabel *m_people_head, *m_device_head, *m_device_said, *m_follow_note;
	QTableWidget *m_device_table;
	class qtkit_refill *m_device_refill = nullptr;
	QPushButton *m_device_map, *m_device_ring, *m_device_more;
	class QCheckBox *m_follow_own;
	class QTimer *m_device_again;
	QList<device> m_devices;
	QHash<QString, QPair<fix, bool>> m_own_fixes;
	QString m_device, m_device_name, m_device_wanted, m_device_note;
	QHash<QString, QString> m_keep_said_of; /* what came of telling one to keep its position */
	bool m_point_at_device = false, m_lost_open = false, m_estate_read = false, m_follow_read = false;
	uint32_t m_estate_at = 0, m_devices_asked = 0;
	int m_device_waits = 0;
	const device *the_device() const;
	void make_devices(fzn_notebook_view_ask_t ask, void *ask_ctx);
	void fill_devices();
	void fit_devices();
	void date_again();
	QString newest_words() const;
	void put_own_fixes(const struct fzn_rpc_location_own *devices, size_t n);
	void read_devices();
	void read_follow_own();
	bool narrow_now() const;
	void choose_device(const QString &machine, bool by_hand);
	void say_device();
	void open_device_menu(const QPoint &at);
	QString device_where(const device &d) const;
	bool bearing_of(const fix &at, double *deg, double *metres) const;
	void point();
	void read_estate(bool now);

	class QCheckBox *m_more;
	QWidget *m_choices;
	class QCheckBox *m_sample;
	QComboBox *m_every;
	QComboBox *m_share_new;
	class QCheckBox *m_follow;
	bool m_choices_reading = false;
	void read_choices();
	bool set_choice(const char *key, const QString &value);

public:
	/* The choices, for a test: keep this device's position; how often (0 the
	 * default 30 s, 1 five minutes, 2 fifteen, 3 an hour); what new contacts
	 * see (0 none, 1 exactly, 2 about 1 km, 3 about 10 km); follow contacts. */
	void choose_sample(bool on);
	void choose_every(int i);
	void choose_share_new(int i);
	void choose_follow(bool on);
	bool samples() const;
	int every() const;
	int share_new() const;
};

#endif /* FZN_GUI_LOCATION_VIEW_H */
