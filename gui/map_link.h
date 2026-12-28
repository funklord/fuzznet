/*
 * gui/map_link.h -- a place as what opens a map there (sec 1197), for a contact's and for a device
 * of one's own (sec 2190): geo: on Android, where any maps program takes it, and OpenStreetMap
 * elsewhere.
 *
 * Header-only, with no Q_OBJECT.
 */
#ifndef FZN_GUI_MAP_LINK_H
#define FZN_GUI_MAP_LINK_H

#include <QString>
#include <QUrl>

#include <stdint.h>

inline QUrl fzn_map_link(int32_t lat_e7, int32_t lon_e7, const QString &name)
{
	const QString lat = QString::number(lat_e7 / 1e7, 'f', 7), lon = QString::number(lon_e7 / 1e7, 'f', 7);
#ifdef Q_OS_ANDROID
	/* geo:0,0?q=LAT,LON(LABEL) puts a pin there in any maps app. */
	QUrl url(QStringLiteral("geo:0,0"));
	url.setQuery(QStringLiteral("q=%1,%2(%3)").arg(lat, lon, name));
	return url;
#else
	(void)name;
	return QUrl(QStringLiteral("https://www.openstreetmap.org/?mlat=%1&mlon=%2#map=15/%1/%2").arg(lat, lon));
#endif
}

#endif
