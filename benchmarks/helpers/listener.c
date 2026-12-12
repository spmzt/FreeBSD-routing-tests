#include <sys/param.h>
#include <sys/socket.h>

#include <net/if.h>
#include <net/route.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_route.h>
#include <netlink/netlink_snl_route_parsers.h>

#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "paths.h"

int
main(int argc, char **argv)
{
	int one = 1, buf = 2 * 1024 * 1024;
	char host[MAXHOSTNAMELEN];
	if (argc != 4 || gethostname(host, sizeof(host)) ||
	    strcmp(host, "nhgrp-bench"))
		errx(1, "expected private benchmark VNET");
	int af = atoi(argv[2]) == 4 ? AF_INET : AF_INET6;
	unsigned count = atoi(argv[3]), adds = 0, deletes = 0, changes = 0;
	bool nl = strcmp(argv[1], "nl") == 0, stop = false;
	struct snl_state ss = { 0 };
	int fd;
	if (nl) {
		int group = af == AF_INET ? RTNLGRP_IPV4_ROUTE :
					    RTNLGRP_IPV6_ROUTE;
		if (!snl_init(&ss, NETLINK_ROUTE) ||
		    setsockopt(ss.fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
			&group, sizeof(group)))
			err(1, "subscribe");
		fd = ss.fd;
	} else {
		fd = socket(PF_ROUTE, SOCK_RAW, af);
		if (fd < 0 ||
		    setsockopt(fd, SOL_SOCKET, SO_RERROR, &one, sizeof(one)))
			err(1, "routing socket");
	}
	if (count == 0 || count > 1000000 ||
	    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf)) ||
	    fcntl(fd, F_SETFL, O_NONBLOCK))
		err(1, "listener buffer");
	unsigned char *seen = calloc(count, 1);
	if (seen == NULL)
		err(1, "allocate");
	puts("READY");
	fflush(stdout);
	while (true) {
		struct pollfd fds[] = { { fd, POLLIN, 0 },
			{ stop ? -1 : STDIN_FILENO, POLLIN, 0 } };
		int n = poll(fds, nitems(fds), stop ? 100 : -1);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			err(1, "poll");
		if (n == 0 && stop)
			break;
		if (fds[1].revents & (POLLHUP | POLLIN))
			stop = true;
		if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL))
			errx(1, "route listener socket error");
		if (!(fds[0].revents & POLLIN))
			continue;
		for (;;) {
			unsigned idx, kind = 0;
			if (nl) {
				snl_clear_lb(&ss);
				struct nlmsghdr *h = snl_read_message(&ss);
				if (h == NULL) {
					if (errno == EAGAIN)
						break;
					err(1, "read netlink");
				}
				if (h->nlmsg_type == NLMSG_OVERRUN)
					errx(1, "Netlink overrun");
				if (h->nlmsg_type != RTM_NEWROUTE &&
				    h->nlmsg_type != RTM_DELROUTE)
					continue;
				struct snl_parsed_route r = { 0 };
				if (!snl_parse_nlmsg(&ss, h,
					&snl_rtm_route_parser, &r))
					errx(1, "parse route");
				if (!r.rta_dst || r.rta_dst->sa_family != af ||
				    !bench_index(r.rta_dst, count, &idx))
					continue;
				kind = h->nlmsg_type == RTM_NEWROUTE ? 1 : 2;
			} else {
				union {
					struct rt_msghdr h;
					char bytes[16384];
				} msg;
				ssize_t bytes = read(fd, &msg, sizeof(msg));
				if (bytes < 0 && errno == EAGAIN)
					break;
				if (bytes < 0)
					err(1, "read route");
				if ((size_t)bytes < sizeof(msg.h) ||
				    msg.h.rtm_version != RTM_VERSION ||
				    !(msg.h.rtm_addrs & RTA_DST) ||
				    msg.h.rtm_errno)
					continue;
				if (msg.h.rtm_type != RTM_ADD &&
				    msg.h.rtm_type != RTM_DELETE &&
				    msg.h.rtm_type != RTM_CHANGE)
					continue;
				struct sockaddr *dst = (void *)(msg.bytes +
				    sizeof(msg.h));
				if ((size_t)bytes < sizeof(msg.h) +
					    (af == AF_INET ?
						    sizeof(struct sockaddr_in) :
						    sizeof(
							struct sockaddr_in6)) ||
				    dst->sa_family != af ||
				    !bench_index(dst, count, &idx))
					continue;
				kind = msg.h.rtm_type == RTM_ADD ? 1 :
				    msg.h.rtm_type == RTM_DELETE ? 2 :
								   4;
			}
			seen[idx] |= kind;
			if (kind == 1)
				adds++;
			else if (kind == 2)
				deletes++;
			else
				changes++;
		}
	}
	unsigned complete = 0;
	for (unsigned i = 0; i < count; i++)
		if ((seen[i] & 3) == 3)
			complete++;
	printf(
	    "{\"adds\":%u,\"deletes\":%u,\"changes\":%u,\"prefixes_with_add_delete\":%u}\n",
	    adds, deletes, changes, complete);
	return (complete == count ? 0 : 2);
}
