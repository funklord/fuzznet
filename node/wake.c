/* See wake.h. */

#include "wake.h"
#include "../hex/hex.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int word(const uint8_t **at, size_t *left, const uint8_t **w, size_t *w_len)
{
	size_t i = 0;

	while (*left && **at == ' ') {
		(*at)++;
		(*left)--;
	}
	if (!*left)
		return 0;
	while (i < *left && (*at)[i] != ' ')
		i++;
	*w = *at;
	*w_len = i;
	*at += i;
	*left -= i;
	return 1;
}

static int mac_of(const uint8_t *w, size_t n, uint8_t mac[6])
{
	size_t i;

	if (n != 17u)
		return 0;
	for (i = 0; i < 6u; i++) {
		int hi = fzn_hex_digit(w[3u * i]), lo = fzn_hex_digit(w[3u * i + 1u]);

		if (hi < 0 || lo < 0 || (i < 5u && w[3u * i + 2u] != ':' && w[3u * i + 2u] != '-'))
			return 0;
		mac[i] = (uint8_t)((hi << 4) | lo);
	}
	return 1;
}

/* A.B.C.D[:PORT] */
static int address_of(const uint8_t *w, size_t n, uint8_t address[4], uint16_t *port)
{
	size_t i = 0, part = 0;
	unsigned v = 0;
	int digits = 0;

	for (; i <= n; i++) {
		if (i == n || w[i] == '.' || w[i] == ':') {
			if (!digits || v > 255u || part > 3u)
				return 0;
			address[part++] = (uint8_t)v;
			v = 0;
			digits = 0;
			if (i < n && w[i] == ':')
				break;
			if (i < n && w[i] == '.' && part == 4u)
				return 0;
			continue;
		}
		if (w[i] < '0' || w[i] > '9' || digits > 3)
			return 0;
		v = v * 10u + (unsigned)(w[i] - '0');
		digits++;
	}
	if (part != 4u)
		return 0;
	if (i < n) {
		unsigned p = 0;

		if (i + 1u >= n || n - i - 1u > 5u)
			return 0;
		for (i++; i < n; i++) {
			if (w[i] < '0' || w[i] > '9')
				return 0;
			p = p * 10u + (unsigned)(w[i] - '0');
		}
		if (!p || p > 65535u)
			return 0;
		*port = (uint16_t)p;
	}
	return 1;
}

int fzn_wake_parse(const uint8_t *value, size_t len, fzn_wake_t *out)
{
	const uint8_t *w;
	size_t w_len, i;

	if (!value || !out)
		return 0;
	memset(out, 0, sizeof(*out));
	if (!word(&value, &len, &w, &w_len))
		return 0;
	if (w_len == 3u && memcmp(w, "lan", 3u) == 0) {
		if (!word(&value, &len, &w, &w_len) || !mac_of(w, w_len, out->mac))
			return 0;
		memset(out->address, 255, sizeof(out->address));
		out->port = FZN_WAKE_PORT;
		if (word(&value, &len, &w, &w_len)
		    && (!address_of(w, w_len, out->address, &out->port) || word(&value, &len, &w, &w_len)))
			return 0;
		out->kind = FZN_WAKE_LAN;
		return 1;
	}
	if (w_len == 6u && memcmp(w, "object", 6u) == 0) {
		if (!word(&value, &len, &w, &w_len) || !w_len || w_len > FZN_WAKE_OBJECT_MAX)
			return 0;
		for (i = 0; i < w_len; i++)
			if (!((w[i] >= 'a' && w[i] <= 'z') || (w[i] >= '0' && w[i] <= '9') || w[i] == '_'))
				return 0;
		memcpy(out->object, w, w_len);
		out->object[w_len] = '\0';
		out->object_len = w_len;
		if (word(&value, &len, &w, &w_len))
			return 0;
		out->kind = FZN_WAKE_OBJECT;
		return 1;
	}
	return 0;
}

void fzn_wake_packet(const uint8_t mac[6], uint8_t out[FZN_WAKE_PACKET_LEN])
{
	size_t i;

	memset(out, 0xff, 6u);
	for (i = 0; i < 16u; i++)
		memcpy(out + 6u + 6u * i, mac, 6u);
}

int fzn_wake_send_lan(const fzn_wake_t *w)
{
	uint8_t packet[FZN_WAKE_PACKET_LEN];
	struct sockaddr_in to;
	int fd, on = 1, rc;

	if (!w || w->kind != FZN_WAKE_LAN)
		return -1;
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return -1;
	(void)setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on));
	memset(&to, 0, sizeof(to));
	to.sin_family = AF_INET;
	to.sin_port = htons(w->port);
	memcpy(&to.sin_addr, w->address, 4u);
	fzn_wake_packet(w->mac, packet);
	rc = sendto(fd, packet, sizeof(packet), 0, (const struct sockaddr *)&to, sizeof(to))
	             == (ssize_t)sizeof(packet)
	         ? 0
	         : -1;
	close(fd);
	return rc;
}
