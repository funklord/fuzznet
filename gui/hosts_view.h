/*
 * This user's other hosts, as a widget: fuzznet sec 1124.
 *
 * Each of the user's hosts this one knows -- its name, its key's first
 * bytes, where it is reached, and whether either holds a pairing to the
 * other, as the node judged it when it listed them. A person sets where one
 * is reached, by HOST:PORT.
 *
 * AND A BACKUP OF THIS HOST, sec 1133: its keys and state copied by the node
 * into an empty directory of this user's, with the warning that matters
 * said first -- whoever holds the copy can act as this host.
 *
 * ADMIN, sec 1157 (fuzzypickles' hosts page, inbox 20261114T0128Z): a chosen
 * host made an admin -- the node grants it and answers the chain, shown for
 * the person to carry to that host -- and a chain given to THIS host
 * applied, after which its node starts again in place to act with it
 * (`set admin`, fuzznet sec 658); and whom this host has granted admin,
 * named as its hosts, standing or revoked.
 * AND RESETTING THIS HOST, sec 1215 (the holder, sec 1208: "possible but
 * hard"): its keys and state wiped and its node stopped, behind a warning
 * that it cannot be undone and the host's own name typed out in full.
 * AND UNLINKING A HOST, sec 1595 (the holder, 2026-12-01: "unlinking hosts
 * should be done"): this host sends the chosen one nothing more, until it
 * is linked again. A person who has lost a phone will take an unlink for the
 * end of that phone's access, and it is not -- its grant ends by k votes to
 * revoke it, which the governance view asks for -- so the first press only
 * says that, and the user's other hosts still sending to it, and a second
 * press on the same host unlinks it. The view says where revoking is.
 *
 * AND A RESTORE THAT IS NOT FOR A THEFT, sec 2035: a backup restored while the
 * device it is of may still run makes the two one device, and a friend's next
 * line goes to whichever answers. Restore's first press says so and offers
 * joining this device instead; the second restores. After one, the way out --
 * another device joined and put in charge -- is Hand over: everything here
 * handed to the host chosen, said done only once it lacks nothing, before this
 * key is taken out there.
 *
 * AND WHAT THIS DEVICE IS CALLED, sec 1714: `host/name`, the name every
 * device of the estate lists it by, shown first and changed in place, as
 * KDE Connect keeps its own device's name at the top; emptied, the device
 * goes by its plain name again.
 *
 * AND THE REST IN PARTS, sec 2155, under "More choices": backing up first and
 * open, then the spare, a device in other hands, hosts that are no device, the
 * apps that use this one, authority given to it, and resetting it. Their names
 * stand under each other and one is open at a time, as a phone's settings and
 * the older control panels part theirs: fifteen matters on one page buried the
 * one a person should meet early.
 *
 * Through the typed client on the host's ask callback (`rpc_ask.h`), as the
 * contacts and devices views are. NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_HOSTS_VIEW_H
#define FZN_GUI_HOSTS_VIEW_H

#include "notebook_view.h"
#include "press_again.h"

#include <QHash>
#include <QList>
#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;
struct fzn_gui_rpc;

class fzn_hosts_view : public QWidget {
public:
	/* EVERY ACT'S OUTCOME TOLD THE HOST'S LOG (sec 1553). */
	void on_log(std::function<void(const QString &line)> log);
	/* The binary asks answered by a test, as fzn_photo_view's. */
	void answer_binary(int (*answer)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
	                                 size_t *reply_len),
	                   void *ctx);
	/* TOLD AFTER A CHAIN IS APPLIED HERE (sec 1553). */
	void on_capabilities_changed(std::function<void()> changed);
	fzn_hosts_view(fzn_notebook_view_ask_t ask, void *ask_ctx, QWidget *parent = nullptr);
	~fzn_hosts_view() override;

	/* Ask for this user's hosts and show them. Whether the node answered. */
	bool refresh();
	/* WHAT THIS HOST HOLDS, sec 1505: each capability its chains grant it,
	 * and whether it is usable, read with the host itself. */
	QString held() const;
	/* Which of this user's devices this one has no way to, and what mends it; empty for none. */
	QString unreached() const;

	/* WHAT A PERSON DOES, public because a headless test cannot click. */
	void select(int row);
	/* THE HOST CHOSEN MADE TO RING so that it is found, or no more (sec 2183), as the estate's
	 * list and the map do it; what comes of it is said in the status line, read again until it
	 * has ended. `read_rings` is that reading, off the window's thread as every reading this view
	 * makes by itself, on and on; `reading` while one is out. The program's ask is called on the
	 * window's thread unless it says that it may be called on others (gui/ask_aside.h). */
	bool ring(bool on);
	bool rings() const;
	void read_rings();
	bool reading() const;
	void ask_from_threads(bool safe);
	/* THIS DEVICE'S NAME, sec 1714: typed, then saved -- empty, the plain
	 * name again. Whether the node took it. */
	/* THE HOST PROGRAM'S NAME for the page where a device is voted out,
	 * sec 1748: "Governance" until it says. A person who lost a device is
	 * sent there by name. */
	void set_governance_page(const QString &name);
	/* THE HOST PROGRAM'S NAME for the page whose machines' menu marks one
	 * lost or stolen (sec 1831): "Machines" until it says. A person who
	 * lost a device is sent there by name. */
	void set_lost_page(const QString &name);
	void set_name_text(const QString &name);
	bool rename();
	QString name_text() const;
	QString name_hint() const;
	void set_address_text(const QString &address);
	bool set_address();
	/* REACHED OVER SSH, sec 1893: `way` "JUMP HOST", "HOST", or empty to end it. */
	void set_ssh_text(const QString &way);
	bool set_ssh();
	QString ssh_text() const;
	bool back_up(const QString &dir);
	/* THIS DEVICE IN ONE FILE, sec 1761, sealed by a passphrase typed twice,
	 * wherever the person chooses to keep it -- a phone's picker too, whose
	 * places are no directory. And such a file opened on a device nobody has
	 * used, which is that device from then on. MADE OFF THE WINDOW'S THREAD (sec 2192):
	 * whether it was begun; the status line says how far it is and what came of it,
	 * `backup_done` whether the last was done, and `stop_backup` ends one under way with
	 * nothing left of it. */
	bool back_up_to(const QString &path, const QString &pass, const QString &again);
	bool restore_from(const QString &path, const QString &pass);
	bool backup_under_way() const;
	bool backup_done() const;
	void stop_backup();
	/* RESTORE PRESSED, sec 2035: false at the first press, which says what a restore beside
	 * a device still running does and offers joining instead; true at a second in time. */
	bool restore_pressed();
	/* WHERE THIS DEVICE IS JOINED BY A CODE, named in those words ("Devices" until said),
	 * and a button there where the host program gives a way to it. */
	void set_join_page(const QString &name);
	void on_join_instead(std::function<void()> go);
	bool join_instead_shown() const;
	/* EVERYTHING HERE HANDED TO THE HOST CHOSEN, sec 2035, which must be in charge: begun,
	 * then looked at every few seconds until it lacks nothing (1), or failed (-1); 0
	 * while it goes on. `hand_over_key` is the host it was begun for. */
	bool hand_over();
	int poll_hand_over();
	QString hand_over_key() const;
	/* When it was last backed up, as said. */
	/* A SPARE, sec 1870: made, and its text then on the screen until it is put away; one
	 * typed in, so that what is taken out next is signed by it too. */
	/* THE SECRET, sec 1938: three words made and shown once, worked on an hour; or typed, and
	 * worked through to open. `read_secret` says how far, and is asked again while it works. */
	bool make_secret();
	bool use_secret(const QString &words);
	void read_secret();
	void show_secret(bool known, const struct fzn_rpc_secret &s);
	QString secret_said() const;
	bool make_spare();
	void spare_written(); /* the text off the screen again */
	bool use_spare(const QString &text);
	/* THE ONE IN HAND, sec 1870: whether there is one, and put away before its ten minutes. */
	bool spare_held() const;
	bool put_spare_away();
	QString spare_shown() const;
	QString spares() const;
	/* A SPARE NOBODY SAW, sec 2028: made by a node that did not answer for it, so its text
	 * reached nobody. Not counted as one the person has; offered to be taken out. */
	bool spare_unseen() const { return !m_spare_unseen.isEmpty(); }
	/* A SPARE SHOWN AND NEVER SAID TO BE WRITTEN DOWN, by this host's mark
	 * `spare/written/` (sec 2055): shown in a window since closed, so not counted;
	 * "I have written it down" says it is, or it is taken out as one nobody saw. */
	bool spare_unsaid() const { return !m_spare_unsaid.isEmpty(); }
	bool take_out_unseen_spare();
	/* A PERSON'S BUTTON, sec 1931: everything halted, at the second press within a few seconds,
	 * and taken back on the device that pressed it. `halted` says whether it stands, in words. */
	bool halt();
	bool unhalt();
	QString halted() const;
	/* CHANGES TO WHO IS IN CHARGE TAKE TWO DEVICES, or one (sec 1937): asked of this device, and
	 * holding once as many have asked as it takes now. */
	bool set_two(bool two);
	bool two_shown() const;
	bool two_checked() const;
	/* A MACHINE'S OWN HOST KEPT AS A FALLBACK (sec 1939), offered for the host chosen where it is its
	 * machine's own: put in charge so, or taken out again. */
	bool set_fallback(bool on);
	bool fallback_shown() const;
	bool fallback_checked() const;
	/* WHAT ANOTHER DEVICE CHANGED in who has a say, sec 1874, above the list while there is any. */
	class fzn_power_view *power() const { return m_power; }
	/* A MACHINE MOVED OUT of one's own devices, sec 1883, under More choices. */
	class fzn_apart_view *machine_apart() const { return m_apart; }
	/* THE APPS THAT USE THIS DEVICE, sec 1928, under More choices. */
	class fzn_clients_view *clients() const { return m_clients; }
	QString backed_up() const;
	/* RESETTING THIS HOST, sec 1215: possible, and hard to do by accident.
	 * Its keys and everything it holds wiped, and its node stopped -- only
	 * once what is typed is this host's name exactly, which `reset_phrase`
	 * says (its key's first 16 hex where it has no name). Whether it was. */
	void set_reset_text(const QString &typed);
	QString reset_phrase() const;
	bool reset_host();
	/* THIS HOST OUT OF THE ESTATE by its own word, sec 2256: another device in charge asked
	 * whether it has everything here, then to take this one out, and then a reset. Behind
	 * the same typed name. Where something is only here it says what, and the button then
	 * leaves without it. Whether it was begun; `leaving` while it goes on. */
	bool leave_estate();
	bool leaving() const { return m_leaving != 0; }
	bool make_admin();
	/* UNLINK THE CHOSEN HOST, sec 1595, or link an unlinked one again: the
	 * first press on a linked host says what unlinking does not do, the
	 * second unlinks it. Whether anything was done. `unlink_text` is the
	 * button's words now. */
	bool unlink();
	QString unlink_text() const;
	/* THE CHOSEN HOST ITS MACHINE'S OWN, sec 1900, and nobody's device: a server's. Whether
	 * it was said; `machine_own` as it stands for the host chosen. */
	bool set_machine_own(bool own);
	bool machine_own() const;
	void set_chain_text(const QString &chain);
	bool apply_chain();

	/* THE PARTS UNDER "More choices", sec 2155: their names in order; the one
	 * open, or -1; and one opened, which closes the one that was. */
	QStringList part_names() const;
	int part_open() const;
	void open_part(int part);

	/* WHAT IS ON SCREEN: each host as its cells joined by " | ", the
	 * address line, and the status line. */
	QStringList rows() const;
	QString address_text() const;
	QString status() const;
	/* The chain a grant answered, to carry to its host; and whom this host
	 * has granted admin, as said. */
	/* Whether the chain granted is drawn as a code (sec 1554). */
	bool chain_drawn() const;
	QString granted_chain() const;
	QStringList granted() const;

private:
	class QCheckBox *m_more = nullptr;
	QWidget *m_choices = nullptr;
	struct part {
		QPushButton *name;
		QWidget *body;
	};
	QList<part> m_parts;
	int m_chain_part = -1;
	void resizeEvent(class QResizeEvent *event) override;
	struct fzn_gui_rpc *m_rpc;

	QTableWidget *m_table;
	QLineEdit *m_name;
	QPushButton *m_rename;
	QLineEdit *m_address, *m_ssh;
	QLabel *m_unreached; /* those no way is known to, sec 2218 */
	QPushButton *m_set, *m_ssh_set;
	QPushButton *m_refresh;
	QLineEdit *m_backup_pass, *m_backup_again;
	class fzn_power_view *m_power;
	class fzn_apart_view *m_apart;
	class fzn_clients_view *m_clients;
	QLabel *m_spares;
	QLineEdit *m_spare_typed;
	class QPushButton *m_spare_make, *m_spare_use, *m_spare_written, *m_spare_away, *m_spare_drop;
	/* SPARES NOT COUNTED AS HAD, sec 2028, by key: the one shown until it is written down,
	 * and those a silent node made that nobody saw. `m_spare_before` the keys there were
	 * when a make went unanswered, until a list says which is new. */
	QStringList m_spare_unconfirmed, m_spare_unseen, m_spare_before;
	/* THOSE THIS HOST MARKED SHOWN, sec 2055, and not shown in this window. */
	QStringList m_spare_unsaid;
	/* THE NODE'S MARK OF ONE, sec 2055: "shown", "written", empty for none or unread. */
	QByteArray spare_mark(const QString &key);
	bool spare_mark_set(const QString &key, const char *value);
	bool m_spare_unsure = false;
	QLabel *m_secret_said;
	QLineEdit *m_secret_typed;
	class QPushButton *m_secret_make, *m_secret_use, *m_secret_stop;
	class QTimer *m_secret_timer;
	bool m_secret_shown = false; /* the words on screen, as they were made */
	QByteArray m_secret_id;      /* the work they are of, sec 2189 */
	bool m_secret_lost = false;  /* and it was stopped from elsewhere */
	class QPlainTextEdit *m_spare_text;
	QLabel *m_spare_said = nullptr;
	void say_spare(const QString &line);
	void read_spares();
	QLabel *m_halted;
	QPushButton *m_halt, *m_unhalt;
	fzn_press_again m_halt_again;
	class QCheckBox *m_two;
	QLabel *m_two_note;
	class QCheckBox *m_fallback;
	QLabel *m_fallback_note;
	void read_fallback(int row, bool own);
	void read_halt();
	QPushButton *m_restore;
	fzn_press_again m_restore_again;
	QLabel *m_restore_beside;
	QPushButton *m_join_instead, *m_hand_over;
	class QTimer *m_hand_timer;
	QString m_join_page, m_hand_key, m_hand_name;
	std::function<void()> m_join_go;
	size_t m_hand_lacking = (size_t)-1;
	bool m_hand_waits = false;  /* another device is asked about first, sec 2189 */
	int m_hand_files_looks = 0; /* looks in a row lacking files alone */
	qint64 m_hand_moved = 0;
	QLabel *m_backed_up;
	enum backup_state { NONE, UNDER_WAY, DONE, FAILED };
	class fzn_ask_aside *m_backup_work, *m_backup_looks, *m_backup_stops;
	QPushButton *m_backup_stop;
	class QTimer *m_backup_timer;
	backup_state m_backup_at = NONE;
	QByteArray m_restored_over; /* whom this device was before a restore, until it answers as another */
	void backup_at(backup_state at, const QString &words);
	bool backup_begun(const std::function<std::function<void()>(struct fzn_gui_rpc *rpc)> &work, const QString &words);
	void look_at_backup();
	void restored(uint64_t made, const QByteArray &over);
	void read_backed_up();
	bool pass_ok(const QString &pass, const QString &again);
	QLineEdit *m_reset_typed;
	QPushButton *m_reset;
	QPushButton *m_leave;
	class QTimer *m_leave_timer;
	int m_leaving = 0;	 /* 1 asking what the other has, 2 going */
	bool m_leave_anyway = false; /* what is only here was said, and the next press lets it go */
	void look_at_leaving();
	void leave_over(const QString &words);
	QLabel *m_reset_note;
	QLabel *m_lost;
	QString m_governance;
	QString m_reset_phrase;
	unsigned char m_user[32];
	bool m_user_known = false;
	void read_self();
	QLabel *m_held;
	QString m_address_for; /* the host the address box was filled for */
	QPushButton *m_back_up;
	QPushButton *m_make_admin;
	/* UNLINKING, sec 1595: each row's whole key and whether the node has it
	 * unlinked, and the row a first press armed, -1 for none. */
	QCheckBox *m_machine_own;
	/* MADE TO RING, sec 2190: its button, the hosts asked from here and not ended, by key, and
	 * the reading of how they stand. */
	QPushButton *m_ring;
	QStringList m_ringing;
	QHash<QString, QString> m_names; /* each one's name as last seen, for one taken out or lost */
	class QTimer *m_ring_timer;
	/* WHAT IS READ BY ITSELF, and what a person did since it was asked: that stands over it. */
	class fzn_ask_aside *m_aside;
	unsigned m_ring_acts = 0, m_secret_acts = 0;
	QString chosen_key() const;
	QPushButton *m_unlink;
	QStringList m_row_keys; /* hex, 64 */
	QList<bool> m_row_unlinked;
	int m_unlink_armed = -1;
	QLineEdit *m_given;   /* the chain a grant answered, read-only */
	QLineEdit *m_chain;   /* a chain given to this host */
	QPushButton *m_apply;
	QLabel *m_granted;
	QStringList m_granted_said;
	QLabel *m_status;
	class fzn_qr_view *m_chain_qr = nullptr;
	std::function<void(const QString &)> m_log;
	std::function<void()> m_capabilities_changed;
	void say(const QString &line);
};

#endif /* FZN_GUI_HOSTS_VIEW_H */
