/*
 * gui/conversation_name.h -- a conversation as a person reads its name.
 *
 * The views address a group's conversation as `@NAME`, the node's form,
 * and printed it so: "With @Family" over the group's lines and "@Family"
 * in the share list, where the list of conversations says "Family" under
 * Groups (fuzzypickles' Android walk, item 11). The `@` is an address, not
 * a name: a group is named, and said to be one.
 *
 * Header-only, so a host needs nothing compiled for it.
 */
#ifndef FZN_GUI_CONVERSATION_NAME_H
#define FZN_GUI_CONVERSATION_NAME_H

#include <QObject>
#include <QString>

/* `@NAME` as "NAME (group)"; a contact's name as it is. */
inline QString fzn_conversation_name(const QString &to)
{
	return to.startsWith(QLatin1Char('@')) ? QObject::tr("%1 (group)").arg(to.mid(1)) : to;
}

#endif /* FZN_GUI_CONVERSATION_NAME_H */
