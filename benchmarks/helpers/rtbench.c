/*
 * Routing control-plane micro benchmark for the nexthop metric changes.
 *
 * Usage: rtbench <mode> <count> <rounds> <ifname> <gw1> <gw2>
 *
 * Modes:
 *  nl-gw          netlink: add/del <count> host routes via RTA_GATEWAY
 *  nl-gw-metric   same, with RTA_PRIORITY 50
 *  nl-nhid        netlink: add/del <count> host routes via RTA_NH_ID
 *  nl-nhid-metric same, with RTA_PRIORITY 50 (one metric for all routes)
 *  nl-nhid-vary   same, with a distinct RTA_PRIORITY for every route
 *  rs-change      rtsock: add <count> routes via gw1, RTM_CHANGE all to gw2
 *  rs-change-metric  same, but routes are added with -metric 50
 *
 * Every operation is a synchronous request/ack. Prints ns per operation.
 */
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_route.h>

#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define NHID	 1000
#define BASE_DST 0x0a000001 /* 10.0.0.1 */
#define METRIC	 50

static uint64_t
now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC_PRECISE, &ts);
	return ((uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec);
}

static int
nl_txn(struct snl_state *ss, struct snl_writer *nw)
{
	struct snl_errmsg_data e = {};
	struct nlmsghdr *hdr;

	hdr = snl_finalize_msg(nw);
	if (hdr == NULL || !snl_send_message(ss, hdr))
		errx(1, "netlink send failed");
	if (!snl_read_reply_code(ss, hdr->nlmsg_seq, &e) && e.error == 0)
		e.error = EPROTO;
	snl_clear_lb(ss);
	return (e.error);
}

static int
nl_nexthop(struct snl_state *ss, bool add, uint32_t ifindex, struct in_addr gw)
{
	struct snl_writer nw;
	struct nlmsghdr *hdr;
	struct nhmsg *nhm;

	snl_init_writer(ss, &nw);
	hdr = snl_create_msg_request(&nw,
	    add ? RTM_NEWNEXTHOP : RTM_DELNEXTHOP);
	if (add)
		hdr->nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
	nhm = snl_reserve_msg_object(&nw, struct nhmsg);
	nhm->nh_family = AF_INET;
	snl_add_msg_attr_u32(&nw, NHA_ID, NHID);
	if (add) {
		snl_add_msg_attr_u32(&nw, NHA_OIF, ifindex);
		snl_add_msg_attr(&nw, NHA_GATEWAY, sizeof(gw), &gw);
	}
	return (nl_txn(ss, &nw));
}

static int
nl_route(struct snl_state *ss, bool add, uint32_t dst_host, bool use_nhid,
    struct in_addr gw, uint32_t metric)
{
	struct snl_writer nw;
	struct nlmsghdr *hdr;
	struct rtmsg *rtm;
	struct in_addr dst = { .s_addr = htonl(dst_host) };

	snl_init_writer(ss, &nw);
	hdr = snl_create_msg_request(&nw, add ? RTM_NEWROUTE : RTM_DELROUTE);
	if (add)
		hdr->nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
	rtm = snl_reserve_msg_object(&nw, struct rtmsg);
	rtm->rtm_family = AF_INET;
	rtm->rtm_dst_len = 32;
	rtm->rtm_protocol = RTPROT_STATIC;
	rtm->rtm_type = RTN_UNICAST;
	snl_add_msg_attr(&nw, RTA_DST, sizeof(dst), &dst);
	if (add) {
		if (use_nhid)
			snl_add_msg_attr_u32(&nw, RTA_NH_ID, NHID);
		else
			snl_add_msg_attr(&nw, RTA_GATEWAY, sizeof(gw), &gw);
		if (metric != 0)
			snl_add_msg_attr_u32(&nw, RTA_PRIORITY, metric);
	}
	return (nl_txn(ss, &nw));
}

static void
bench_nl(const char *mode, int count, int rounds, uint32_t ifindex,
    struct in_addr gw)
{
	struct snl_state ss;
	bool use_nhid = (strncmp(mode, "nl-nhid", 7) == 0);
	bool metric = (strstr(mode, "-metric") != NULL);
	bool vary = (strstr(mode, "-vary") != NULL);
	uint64_t t0, t1, t2;
	int error;

	if (!snl_init(&ss, NETLINK_ROUTE))
		err(1, "snl_init");

	if (use_nhid) {
		nl_nexthop(&ss, false, ifindex, gw);
		if ((error = nl_nexthop(&ss, true, ifindex, gw)) != 0)
			errc(1, error, "RTM_NEWNEXTHOP");
	}

	for (int r = 0; r < rounds; r++) {
		t0 = now_ns();
		for (int i = 0; i < count; i++) {
			uint32_t m = vary ? (uint32_t)(100 + i) :
					    (metric ? METRIC : 0);

			error = nl_route(&ss, true, BASE_DST + i, use_nhid, gw,
			    m);
			if (error != 0)
				errc(1, error, "RTM_NEWROUTE %d", i);
		}
		t1 = now_ns();
		for (int i = 0; i < count; i++) {
			error = nl_route(&ss, false, BASE_DST + i, use_nhid, gw,
			    0);
			if (error != 0)
				errc(1, error, "RTM_DELROUTE %d", i);
		}
		t2 = now_ns();
		printf("%s round %d add %ju ns/op del %ju ns/op\n", mode, r,
		    (uintmax_t)((t1 - t0) / count),
		    (uintmax_t)((t2 - t1) / count));
	}

	if (use_nhid)
		nl_nexthop(&ss, false, ifindex, gw);
}

struct rs_msg {
	struct rt_msghdr rtm;
	struct sockaddr_in dst;
	struct sockaddr_in gw;
};

static int
rs_route(int s, int cmd, uint32_t dst_host, struct in_addr gw, uint32_t metric)
{
	static int seq;
	struct rs_msg m;

	memset(&m, 0, sizeof(m));
	m.rtm.rtm_msglen = sizeof(m);
	m.rtm.rtm_version = RTM_VERSION;
	m.rtm.rtm_type = cmd;
	m.rtm.rtm_flags = RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC;
	/* rtsock RTA_DST | RTA_GATEWAY; the netlink headers redefine RTA_* */
	m.rtm.rtm_addrs = 0x1 | 0x2;
	m.rtm.rtm_seq = ++seq;
	if (metric != 0) {
		m.rtm.rtm_inits = RTV_METRIC;
		m.rtm.rtm_rmx.rmx_metric = metric;
	}
	m.dst.sin_len = sizeof(m.dst);
	m.dst.sin_family = AF_INET;
	m.dst.sin_addr.s_addr = htonl(dst_host);
	m.gw.sin_len = sizeof(m.gw);
	m.gw.sin_family = AF_INET;
	m.gw.sin_addr = gw;

	if (write(s, &m, sizeof(m)) != sizeof(m))
		return (errno);
	return (0);
}

static void
bench_rs(const char *mode, int count, int rounds, struct in_addr gw1,
    struct in_addr gw2)
{
	bool metric = (strstr(mode, "-metric") != NULL);
	uint64_t t0, t1, t2, t3;
	int error, off = 0, s;

	s = socket(PF_ROUTE, SOCK_RAW, AF_INET);
	if (s == -1)
		err(1, "socket(PF_ROUTE)");
	setsockopt(s, SOL_SOCKET, SO_USELOOPBACK, &off, sizeof(off));

	for (int r = 0; r < rounds; r++) {
		t0 = now_ns();
		for (int i = 0; i < count; i++) {
			error = rs_route(s, RTM_ADD, BASE_DST + i, gw1,
			    metric ? METRIC : 0);
			if (error != 0)
				errc(1, error, "RTM_ADD %d", i);
		}
		t1 = now_ns();
		for (int i = 0; i < count; i++) {
			error = rs_route(s, RTM_CHANGE, BASE_DST + i, gw2, 0);
			if (error != 0)
				errc(1, error, "RTM_CHANGE %d", i);
		}
		t2 = now_ns();
		for (int i = 0; i < count; i++) {
			error = rs_route(s, RTM_DELETE, BASE_DST + i, gw2, 0);
			if (error != 0)
				errc(1, error, "RTM_DELETE %d", i);
		}
		t3 = now_ns();
		printf("%s round %d add %ju ns/op change %ju ns/op "
		       "del %ju ns/op\n",
		    mode, r, (uintmax_t)((t1 - t0) / count),
		    (uintmax_t)((t2 - t1) / count),
		    (uintmax_t)((t3 - t2) / count));
	}
	close(s);
}

int
main(int argc, char **argv)
{
	struct in_addr gw1, gw2;
	uint32_t ifindex;
	int count, rounds;

	if (argc != 7)
		errx(1, "usage: %s mode count rounds ifname gw1 gw2", argv[0]);
	count = atoi(argv[2]);
	rounds = atoi(argv[3]);
	if ((ifindex = if_nametoindex(argv[4])) == 0)
		err(1, "if_nametoindex(%s)", argv[4]);
	if (inet_pton(AF_INET, argv[5], &gw1) != 1 ||
	    inet_pton(AF_INET, argv[6], &gw2) != 1)
		errx(1, "bad gateway");

	if (strncmp(argv[1], "nl-", 3) == 0)
		bench_nl(argv[1], count, rounds, ifindex, gw1);
	else if (strncmp(argv[1], "rs-", 3) == 0)
		bench_rs(argv[1], count, rounds, gw1, gw2);
	else
		errx(1, "unknown mode %s", argv[1]);
	return (0);
}
