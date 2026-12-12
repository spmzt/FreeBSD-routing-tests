#include <sys/param.h>
#include <sys/socket.h>

#include <net/route.h>

#include <err.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

#include "paths.h"

static int fd, seq;

void
rs_open_bench(int family)
{
	struct timeval timeout = { .tv_sec = 5 };
	fd = socket(PF_ROUTE, SOCK_RAW, family);
	if (fd < 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) <
		0)
		err(1, "routing socket");
}

void
rs_op_bench(enum operation op, const union address *dst,
    const union address *gw, unsigned int metric, unsigned int weight)
{
	union {
		struct rt_msghdr h;
		char bytes[16384];
	} req = { 0 }, reply;
	size_t len = sizeof(req.h);
	static const int types[] = { RTM_ADD, RTM_ADD, RTM_GET, RTM_CHANGE,
		RTM_DELETE };
	req.h.rtm_type = types[op];
	req.h.rtm_version = RTM_VERSION;
	req.h.rtm_seq = ++seq;
	req.h.rtm_flags = RTF_STATIC | RTF_HOST | RTF_GATEWAY | RTF_UP;
	req.h.rtm_addrs = RTA_DST;
	memcpy(req.bytes + len, dst, dst->sa.sa_len);
	len += SA_SIZE(&dst->sa);
	if (gw != NULL) {
		req.h.rtm_addrs |= RTA_GATEWAY;
		memcpy(req.bytes + len, gw, gw->sa.sa_len);
		len += SA_SIZE(&gw->sa);
	}
	if (metric) {
		req.h.rtm_inits |= RTV_METRIC;
		req.h.rtm_rmx.rmx_metric = metric;
	}
	if (weight) {
		req.h.rtm_inits |= RTV_WEIGHT;
		req.h.rtm_rmx.rmx_weight = weight;
	}
	req.h.rtm_msglen = len;
	if (write(fd, &req, len) != (ssize_t)len)
		err(1, "rtsock type %u seq %d", req.h.rtm_type, seq);
	for (;;) {
		ssize_t n = read(fd, &reply, sizeof(reply));
		if (n < 0)
			err(1, "rtsock reply");
		if ((size_t)n < sizeof(reply.h) || reply.h.rtm_msglen != n)
			errx(1, "malformed rtsock reply");
		if (reply.h.rtm_pid != getpid() || reply.h.rtm_seq != seq)
			continue;
		if (reply.h.rtm_errno)
			errc(1, reply.h.rtm_errno, "rtsock type %u",
			    req.h.rtm_type);
		if (op == GET &&
		    (reply.h.rtm_type != RTM_GET ||
			!(reply.h.rtm_addrs & RTA_DST) ||
			(size_t)n < sizeof(reply.h) + dst->sa.sa_len ||
			memcmp(reply.bytes + sizeof(reply.h), dst,
			    dst->sa.sa_len) != 0))
			errx(1, "rtsock GET returned another destination");
		return;
	}
}

#include <sys/sysctl.h>

#include <stdlib.h>
void
rs_dump_bench(int af, unsigned count, unsigned width)
{
	int mib[] = { CTL_NET, PF_ROUTE, 0, af, NET_RT_DUMP, 0 };
	size_t len;
	if (sysctl(mib, nitems(mib), NULL, &len, NULL, 0))
		err(1, "size RIB dump");
	char *buf = malloc(len);
	if (!buf || sysctl(mib, nitems(mib), buf, &len, NULL, 0))
		err(1, "RIB sysctl dump");
	uint64_t rows = 0;
	for (size_t off = 0; off < len;) {
		struct rt_msghdr *h = (void *)(buf + off);
		if (len - off < sizeof(*h) || h->rtm_msglen < sizeof(*h) ||
		    h->rtm_msglen > len - off)
			errx(1, "invalid sysctl dump header");
		struct sockaddr *dst = (void *)(h + 1);
		unsigned index;
		if ((h->rtm_flags & RTF_HOST) && (h->rtm_addrs & RTA_DST) &&
		    h->rtm_msglen >= sizeof(*h) +
			    (af == AF_INET ? sizeof(struct sockaddr_in) :
					     sizeof(struct sockaddr_in6)) &&
		    bench_index(dst, count, &index))
			rows++;
		off += h->rtm_msglen;
	}
	free(buf);
	if (rows != (uint64_t)count * width)
		errx(1, "incomplete PF_ROUTE sysctl dump: %ju rows",
		    (uintmax_t)rows);
}
