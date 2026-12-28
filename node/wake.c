/* See wake.h. */

#include "wake.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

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
