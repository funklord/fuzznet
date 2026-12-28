/*
 * What a person is told when a peer's clock and this device's disagree by
 * more than a request lives (fuzznet sec 717): nothing gets through between
 * them, and where both ends used to see only silence, this says why and what
 * to check. For a host's notice line, not a log the person whose clock is
 * wrong would never open. Moved from fuzzypickles' gui/src/clock_notice
 * (sec 1507), the holder's rule being that what every consumer would show
 * is fuzznet's.
 *
 * `names` maps a host key (32 bytes) to the name this device knows it by,
 * a contact or one of the user's own devices; a key it does not know is
 * named by its first eight hex digits. The seconds fuzznetd reports are how
 * long a request had already expired, a lower bound on how far apart the
 * clocks are, so the words say "more than". The row seen most recently is
 * the one named; any others are counted.
 *
 * `estate` is fuzznet's verdict on THIS device's clock against the user's
 * other devices (sec 719's `get clock`), and it says whose clock to set:
 * - wrong: this device's, by how far, shown with or without rows -- the
 *   device whose clock is off is the one that shows it;
 * - right: the peer's, since this one agrees with the user's others;
 * - unsure (fewer than two others measured): the rows alone cannot say,
 *   so the person is asked to check this device's.
 * Empty when there are no rows and the clock is not wrong.
 *
 * `fzn_clock_notice_read` asks the node for all of it through the host's
 * ask callback -- the verdict, the rows, and the names from its contacts
 * and siblings -- so a host shows the notice with one call.
 *
 * NO Q_OBJECT AND THEREFORE NO moc.
 */
#ifndef FZN_GUI_CLOCK_NOTICE_H
#define FZN_GUI_CLOCK_NOTICE_H

#include "notebook_view.h"

#include <QByteArray>
#include <QHash>
#include <QString>

#include <functional>

extern "C" {
#include "../local/rpc.h"
}

QString fzn_clock_notice_text(const fzn_rpc_clock_estate_t &estate, const fzn_rpc_clock_list_t &rows,
                              const QHash<QByteArray, QString> &names);

/* The verdict and the rows' keys and directions, so a notice dismissed
 * stays dismissed until that changes -- a new peer, one turning ahead or
 * behind, or this device's clock turning wrong. */
QString fzn_clock_notice_signature(const fzn_rpc_clock_estate_t &estate, const fzn_rpc_clock_list_t &rows);

/* WHAT A PERSON IS TOLD OF A FUZZNET OF ANOTHER AGE, sec 1759: the same
 * silence for another reason, and shown on the same line. Which device to
 * update is the whole of it -- this one where any is newer, as that is the one
 * in hand. `speaks` is this node's own generation; empty with no rows. */
QString fzn_version_notice_text(unsigned speaks, const fzn_rpc_version_row_t *rows, size_t count,
                                const QHash<QByteArray, QString> &names);

/* A FUZZNET THAT TALKS WITH THIS ONE AND MISSES SOMETHING OF IT, sec 2167: what may not get
 * through, by name, and which of the two is to be updated. `mine` is this node's own level
 * (`../wire/level.h`). Each contact is named once however many hosts of theirs are listed, and
 * of several the one that misses most is named and the rest counted; empty with no rows. */
QString fzn_level_notice_text(unsigned mine, const fzn_rpc_level_row_t *rows, size_t count,
                              const QHash<QByteArray, QString> &names);
/* WHAT STOPPED AT `level`, in the person's language; empty for a level this build has no words
 * for. Its test holds each of the levels to words here. */
QString fzn_level_broke_text(unsigned level);

/* A PERSON'S ONLY DEVICE NOT BACKED UP, sec 1761, or not for three months
 * (`before`): the same line says it, as nobody looks for it until too late.
 * WHERE IT IS DONE is the host's to say, sec 2016, as only it knows its
 * pages: `where`, given, is its own words for the place, put after the act
 * ("Back it up into a file, WHERE."); else `page`, given, is the host's
 * name for the page fzn_hosts_view is on, and the words send a person
 * under its More choices there; with neither, the act is said and no place,
 * rather than a page or a button the host may not have. */
QString fzn_backup_notice_text(bool before, const QString &page = QString(), const QString &where = QString());

/* EXACTLY TWO IN CHARGE AND NO SPARE, secs 1862 and 1870: were one stolen and made to put the
 * other out, nobody could tell which is the owner's. One line, dismissed for good. `page` and
 * `where` as fzn_backup_notice_text takes them. */
QString fzn_spare_notice_text(const QString &page = QString(), const QString &where = QString());

/* WHICH OF THEM A NOTICE SAYS, bits, as one may say several: for a host with a
 * page of its own for what to do, which had only the words to go by. */
enum fzn_notice_about { FZN_NOTICE_CLOCK = 1, FZN_NOTICE_VERSION = 2, FZN_NOTICE_BACKUP = 4, FZN_NOTICE_SPARE = 8, FZN_NOTICE_PARTIAL = 16 };

/* WHERE A NOTICE's ACT IS DONE, in the host's words (sec 2016): asked with the
 * one notice's bit, FZN_NOTICE_BACKUP or FZN_NOTICE_SPARE; empty for none. */
typedef std::function<QString(unsigned about)> fzn_notice_where_t;

/* ALL OF IT FROM THE NODE, a fuzznet of another age said first: the notice's text and its signature, both empty
 * where there is nothing to say; `about`, where given, which it says; `devices_page`, the
 * host's name for the page its devices are listed on, and `where`, the host's words for where
 * each act is, as fzn_backup_notice_text takes them. Whether the node answered. */
bool fzn_clock_notice_read(fzn_notebook_view_ask_t ask, void *ask_ctx, QString *text, QString *signature,
                           unsigned *about = nullptr, const QString &devices_page = QString(),
                           const fzn_notice_where_t &where = fzn_notice_where_t());

#endif /* FZN_GUI_CLOCK_NOTICE_H */
