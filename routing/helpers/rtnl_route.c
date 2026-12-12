/* SPDX-License-Identifier: BSD-2-Clause */

#include <sys/param.h>
#include <sys/module.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#include "netlink/netlink_snl.h"
#include <netlink/netlink_snl_route.h>
#include <netlink/netlink_snl_route_compat.h>
#include <netlink/netlink_snl_route_parsers.h>

#include <errno.h>
#include <unistd.h>
#include <time.h>

#include <atf-c.h>

static struct rtmsg *
prepare_rtm_by_dst(struct snl_writer *nw, char *dst)
{
	struct rtmsg *rtm;
	struct in_addr in_dst;

	inet_pton(AF_INET, dst, &in_dst);
	rtm = snl_reserve_msg_object(nw, struct rtmsg);
	if (rtm == NULL)
		return (NULL);

	rtm->rtm_family = AF_INET;
	rtm->rtm_protocol = RTPROT_STATIC;
	rtm->rtm_type = RTN_UNICAST;
	rtm->rtm_dst_len = 24;
	rtm->rtm_flags = RTF_GATEWAY;
	snl_add_msg_attr_ip4(nw, RTA_DST, &in_dst);

	return (rtm);
}

static void
cleanup_route_by_dst(struct snl_state *ss, struct snl_writer *nw, char *dst)
{
	struct nlmsghdr *hdr, *rx_hdr;

	/* Delete route */
	snl_init_writer(ss, nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(nw, RTM_DELROUTE)) != NULL);
	ATF_REQUIRE(prepare_rtm_by_dst(nw, dst) != NULL);
	ATF_REQUIRE((hdr = snl_finalize_msg(nw)) != NULL);
	ATF_REQUIRE(snl_send_message(ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(ss, hdr->nlmsg_seq)) != NULL);
}

/*
 * Send RTM_NEWROUTE for @dst with @count nexthops in RTA_MULTIPATH.
 * Their gateways are consecutive addresses, starting @first addresses
 * after @gw. Returns the error reported by the kernel.
 */
static int
send_mpath_route(struct snl_state *ss, struct snl_writer *nw, char *dst,
    int flags, const char *gw, int first, int count)
{
	struct nlmsghdr *hdr, *rx_hdr;
	struct snl_errmsg_data e = {};
	struct rtnexthop *rtnh;
	struct in_addr base, addr;
	int off, off2;

	inet_pton(AF_INET, gw, &base);

	snl_init_writer(ss, nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(nw, RTM_NEWROUTE)) != NULL);
	hdr->nlmsg_flags |= flags;
	ATF_REQUIRE(prepare_rtm_by_dst(nw, dst) != NULL);

	off = snl_add_msg_attr_nested(nw, RTA_MULTIPATH);
	for (int i = first; i < first + count; i++) {
		addr.s_addr = htonl(ntohl(base.s_addr) + i);
		off2 = snl_get_msg_offset(nw);
		rtnh = snl_reserve_msg_object(nw, struct rtnexthop);
		rtnh->rtnh_flags = 0;
		rtnh->rtnh_hops = 1;
		rtnh->rtnh_ifindex = 0;
		snl_add_msg_attr_ip4(nw, RTA_GATEWAY, &addr);
		rtnh = snl_restore_msg_offset(nw, off2, struct rtnexthop);
		rtnh->rtnh_len = snl_get_msg_offset(nw) - off2;
	}
	snl_end_attr_nested(nw, off);

	ATF_REQUIRE((hdr = snl_finalize_msg(nw)) != NULL);
	ATF_REQUIRE(snl_send_message(ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(ss, hdr->nlmsg_seq)) != NULL);
	ATF_REQUIRE(snl_parse_errmsg(ss, rx_hdr, &e));

	return (e.error);
}

/*
 * Returns the number of nexthops in the multipath route to @dst,
 * or 0 if the route is not multipath.
 */
static int
get_route_nhops(struct snl_state *ss, struct snl_writer *nw, char *dst)
{
	struct nlmsghdr *hdr, *rx_hdr;
	struct snl_parsed_route r = { .rtax_weight = RT_DEFAULT_WEIGHT };

	snl_init_writer(ss, nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(nw, RTM_GETROUTE)) != NULL);
	ATF_REQUIRE(prepare_rtm_by_dst(nw, dst) != NULL);
	ATF_REQUIRE((hdr = snl_finalize_msg(nw)) != NULL);
	ATF_REQUIRE(snl_send_message(ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(ss, hdr->nlmsg_seq)) != NULL);
	ATF_REQUIRE(snl_parse_nlmsg(ss, rx_hdr, &snl_rtm_route_parser, &r));

	return (r.rta_multipath.count);
}

ATF_TC(rtnl_nhgrp);
ATF_TC_HEAD(rtnl_nhgrp, tc)
{
	atf_tc_set_md_var(tc, "descr", "test nexthop group using netlink");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "netlink");
}

ATF_TC_BODY(rtnl_nhgrp, tc)
{
	struct snl_state ss;
	struct snl_writer nw;
	struct nlmsghdr *hdr, *rx_hdr;
	struct in_addr gw1, gw2;
	struct snl_errmsg_data e = {};
	struct snl_parsed_route r = { .rtax_weight = RT_DEFAULT_WEIGHT };
	struct rtmsg *rtm;
	struct rtnexthop *rtnh;
	int off, off2;

	ATF_REQUIRE_MSG(snl_init(&ss, NETLINK_ROUTE), "snl_init() failed");

	inet_pton(AF_INET, "127.0.0.1", &gw1);
	inet_pton(AF_INET, "127.0.0.2", &gw2);

	/* Create new multipath route */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_NEWROUTE)) != NULL);
	hdr->nlmsg_flags |= NLM_F_CREATE;
	ATF_REQUIRE((rtm = prepare_rtm_by_dst(&nw, "192.0.2.0")) != NULL);

	off = snl_add_msg_attr_nested(&nw, RTA_MULTIPATH);
	/* first nexthop */
	off2 = snl_get_msg_offset(&nw);
	rtnh = snl_reserve_msg_object(&nw, struct rtnexthop);
	rtnh->rtnh_flags = 0;
	rtnh->rtnh_hops = 1;
	rtnh->rtnh_ifindex = 0;
	snl_add_msg_attr_ip4(&nw, RTA_GATEWAY, &gw1);
	rtnh = snl_restore_msg_offset(&nw, off2, struct rtnexthop);
	rtnh->rtnh_len = snl_get_msg_offset(&nw) - off2;

	/* second nexthop */
	off2 = snl_get_msg_offset(&nw);
	rtnh = snl_reserve_msg_object(&nw, struct rtnexthop);
	rtnh->rtnh_flags = 0;
	rtnh->rtnh_hops = 1;
	rtnh->rtnh_ifindex = 0;
	snl_add_msg_attr_ip4(&nw, RTA_GATEWAY, &gw2);
	rtnh = snl_restore_msg_offset(&nw, off2, struct rtnexthop);
	rtnh->rtnh_len = snl_get_msg_offset(&nw) - off2;

	snl_end_attr_nested(&nw, off);

	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_REQUIRE(snl_parse_errmsg(&ss, rx_hdr, &e));
	ATF_REQUIRE_INTEQ(e.error, 0);

	/* Get route and check for its nexthop group */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_GETROUTE)) != NULL);
	ATF_REQUIRE((rtm = prepare_rtm_by_dst(&nw, "192.0.2.0")) != NULL);
	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_CHECK(snl_parse_nlmsg(&ss, rx_hdr, &snl_rtm_route_parser, &r));
	ATF_CHECK(r.rta_knh_id != 0);
	ATF_CHECK_INTEQ(r.rta_multipath.count, 2);

	cleanup_route_by_dst(&ss, &nw, "192.0.2.0");
}

ATF_TC(rtnl_nhop_merge);
ATF_TC_HEAD(rtnl_nhop_merge, tc)
{
	atf_tc_set_md_var(tc, "descr", "test merge of two independent nexthop using netlink");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "netlink");
}

ATF_TC_BODY(rtnl_nhop_merge, tc)
{
	struct snl_state ss;
	struct snl_writer nw;
	struct nlmsghdr *hdr, *rx_hdr;
	struct in_addr gw1, gw2;
	struct snl_errmsg_data e = {};
	struct snl_parsed_route r = { .rtax_weight = RT_DEFAULT_WEIGHT };
	struct rtmsg *rtm;

	ATF_REQUIRE_MSG(snl_init(&ss, NETLINK_ROUTE), "snl_init() failed");

	inet_pton(AF_INET, "127.0.1.1", &gw1);
	inet_pton(AF_INET, "127.0.1.2", &gw2);

	/* Create new route with single nhop */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_NEWROUTE)) != NULL);
	hdr->nlmsg_flags |= NLM_F_CREATE;
	ATF_REQUIRE((rtm = prepare_rtm_by_dst(&nw, "198.51.100.0")) != NULL);
	snl_add_msg_attr_ip4(&nw, RTA_GATEWAY, &gw1);
	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_REQUIRE(snl_parse_errmsg(&ss, rx_hdr, &e));
	ATF_REQUIRE_INTEQ(e.error, 0);

	/* Get route and verify it's NOT a nexthop group */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_GETROUTE)) != NULL);
	ATF_REQUIRE((rtm = prepare_rtm_by_dst(&nw, "198.51.100.0")) != NULL);
	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_CHECK(snl_parse_nlmsg(&ss, rx_hdr, &snl_rtm_route_parser, &r));
	ATF_CHECK(r.rta_knh_id != 0);
	ATF_CHECK_INTEQ(r.rta_multipath.count, 0);

	/* Append anoher nhop */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_NEWROUTE)) != NULL);
	hdr->nlmsg_flags |= NLM_F_APPEND;
	ATF_REQUIRE((rtm = prepare_rtm_by_dst(&nw, "198.51.100.0")) != NULL);
	snl_add_msg_attr_ip4(&nw, RTA_GATEWAY, &gw2);
	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_REQUIRE(snl_parse_errmsg(&ss, rx_hdr, &e));
	ATF_REQUIRE_INTEQ(e.error, 0);

	/* Get route and verify it became a nexthop group */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_GETROUTE)) != NULL);
	ATF_REQUIRE((rtm = prepare_rtm_by_dst(&nw, "198.51.100.0")) != NULL);
	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_CHECK(snl_parse_nlmsg(&ss, rx_hdr, &snl_rtm_route_parser, &r));
	ATF_CHECK(r.rta_knh_id != 0);
	ATF_CHECK_INTEQ(r.rta_multipath.count, 2);

	cleanup_route_by_dst(&ss, &nw, "198.51.100.0");
}

ATF_TC(rtnl_nhgrp_expire);
ATF_TC_HEAD(rtnl_nhgrp_expire, tc)
{
	atf_tc_set_md_var(tc, "descr", "test nhop expiration of a member inside nhgrp using netlink");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "netlink");
}

ATF_TC_BODY(rtnl_nhgrp_expire, tc)
{
	struct snl_state ss;
	struct snl_writer nw;
	struct nlmsghdr *hdr, *rx_hdr;
	struct in_addr gw1, gw2, gw3;
	struct snl_errmsg_data e = {};
	struct snl_parsed_route r = { .rtax_weight = RT_DEFAULT_WEIGHT };
	struct rtmsg *rtm;
	struct rtnexthop *rtnh;
	struct timespec ts;
	int off, off2;

	ATF_REQUIRE_MSG(snl_init(&ss, NETLINK_ROUTE), "snl_init() failed");

	inet_pton(AF_INET, "127.0.2.1", &gw1);
	inet_pton(AF_INET, "127.0.2.2", &gw2);
	inet_pton(AF_INET, "127.0.2.3", &gw3);

	/* create new multipath route */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_NEWROUTE)) != NULL);
	hdr->nlmsg_flags |= NLM_F_CREATE;
	ATF_REQUIRE((rtm = prepare_rtm_by_dst(&nw, "203.0.113.0")) != NULL);

	off = snl_add_msg_attr_nested(&nw, RTA_MULTIPATH);
	/* first nexthop */
	off2 = snl_get_msg_offset(&nw);
	rtnh = snl_reserve_msg_object(&nw, struct rtnexthop);
	rtnh->rtnh_flags = 0;
	rtnh->rtnh_hops = 1;
	rtnh->rtnh_ifindex = 0;
	snl_add_msg_attr_ip4(&nw, RTA_GATEWAY, &gw1);
	rtnh = snl_restore_msg_offset(&nw, off2, struct rtnexthop);
	rtnh->rtnh_len = snl_get_msg_offset(&nw) - off2;

	/* second nexthop */
	off2 = snl_get_msg_offset(&nw);
	rtnh = snl_reserve_msg_object(&nw, struct rtnexthop);
	rtnh->rtnh_flags = 0;
	rtnh->rtnh_hops = 1;
	rtnh->rtnh_ifindex = 0;
	snl_add_msg_attr_ip4(&nw, RTA_GATEWAY, &gw2);
	rtnh = snl_restore_msg_offset(&nw, off2, struct rtnexthop);
	rtnh->rtnh_len = snl_get_msg_offset(&nw) - off2;

	snl_end_attr_nested(&nw, off);

	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_REQUIRE(snl_parse_errmsg(&ss, rx_hdr, &e));
	ATF_REQUIRE_INTEQ(e.error, 0);

	/* append anoher nhop with expiration time */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_NEWROUTE)) != NULL);
	hdr->nlmsg_flags |= NLM_F_APPEND;
	ATF_REQUIRE((rtm = prepare_rtm_by_dst(&nw, "203.0.113.0")) != NULL);
	snl_add_msg_attr_ip4(&nw, RTA_GATEWAY, &gw3);
	/* expire after 1 seconds */
	clock_gettime(CLOCK_REALTIME_FAST, &ts);
	snl_add_msg_attr_u32(&nw, RTA_EXPIRES, ts.tv_sec + 1);
	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_REQUIRE(snl_parse_errmsg(&ss, rx_hdr, &e));
	ATF_REQUIRE_INTEQ(e.error, 0);

	/* get route and check for number of nhops */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_GETROUTE)) != NULL);
	ATF_REQUIRE((rtm = prepare_rtm_by_dst(&nw, "203.0.113.0")) != NULL);
	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_CHECK(snl_parse_nlmsg(&ss, rx_hdr, &snl_rtm_route_parser, &r));
	ATF_CHECK(r.rta_knh_id != 0);
	ATF_CHECK_INTEQ(r.rta_multipath.count, 3);

	/* wait for 2 seconds and try again */
	sleep(2);

	/* get route and check for number of nhops */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_GETROUTE)) != NULL);
	ATF_REQUIRE((rtm = prepare_rtm_by_dst(&nw, "203.0.113.0")) != NULL);
	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_CHECK(snl_parse_nlmsg(&ss, rx_hdr, &snl_rtm_route_parser, &r));
	ATF_CHECK_INTEQ(r.rta_multipath.count, 2);

	cleanup_route_by_dst(&ss, &nw, "203.0.113.0");
}

ATF_TC(rtnl_nhgrp_big_nhops);
ATF_TC_HEAD(rtnl_nhgrp_big_nhops, tc)
{
	atf_tc_set_md_var(tc, "descr", "test RTA_MULTIPATH with too many nhops using netlink");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "netlink");
}

ATF_TC_BODY(rtnl_nhgrp_big_nhops, tc)
{
	struct snl_state ss;
	struct snl_writer nw;
	struct nlmsghdr *hdr, *rx_hdr;
	struct in_addr gw;
	struct snl_errmsg_data e = {};
	struct rtmsg *rtm;
	struct rtnexthop *rtnh;
	int nhop, max_nhop, off, off2;

	max_nhop = 25;
	ATF_REQUIRE_MSG(snl_init(&ss, NETLINK_ROUTE), "snl_init() failed");

	inet_pton(AF_INET, "127.0.2.1", &gw);

	/* create new multipath route */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_NEWROUTE)) != NULL);
	hdr->nlmsg_flags |= NLM_F_CREATE;
	ATF_REQUIRE((rtm = prepare_rtm_by_dst(&nw, "203.0.113.0")) != NULL);

	off = snl_add_msg_attr_nested(&nw, RTA_MULTIPATH);
	for (nhop = 0; nhop < max_nhop; nhop++) {
		off2 = snl_get_msg_offset(&nw);
		rtnh = snl_reserve_msg_object(&nw, struct rtnexthop);
		rtnh->rtnh_flags = 0;
		rtnh->rtnh_hops = nhop + 1;
		rtnh->rtnh_ifindex = 0;
		snl_add_msg_attr_ip4(&nw, RTA_GATEWAY, &gw);
		rtnh = snl_restore_msg_offset(&nw, off2, struct rtnexthop);
		rtnh->rtnh_len = snl_get_msg_offset(&nw) - off2;
	}
	snl_end_attr_nested(&nw, off);

	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_REQUIRE(snl_parse_errmsg(&ss, rx_hdr, &e));
	ATF_REQUIRE_INTEQ(e.error, ENOMEM);

	cleanup_route_by_dst(&ss, &nw, "203.0.113.0");
}

ATF_TC(rtnl_nhgrp_merge);
ATF_TC_HEAD(rtnl_nhgrp_merge, tc)
{
	atf_tc_set_md_var(tc, "descr", "test merge of two nexthop groups using netlink");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "netlink");
}

ATF_TC_BODY(rtnl_nhgrp_merge, tc)
{
	struct snl_state ss;
	struct snl_writer nw;
	char *dst = "198.18.1.0";
	const char *gw = "127.0.3.1";
	/* Sizes of the existing group and of the group merged into it */
	static const struct {
		int orig;
		int add;
	} sizes[] = {
		{ 2, 2 },
		{ 3, 2 },
		{ 2, 3 },
		{ 4, 5 },
		{ 3, 12 },
	};
	int error, orig, add;

	ATF_REQUIRE_MSG(snl_init(&ss, NETLINK_ROUTE), "snl_init() failed");

	for (size_t i = 0; i < nitems(sizes); i++) {
		orig = sizes[i].orig;
		add = sizes[i].add;

		/* Create new multipath route */
		error = send_mpath_route(&ss, &nw, dst, NLM_F_CREATE, gw, 0,
		    orig);
		ATF_REQUIRE_INTEQ(error, 0);
		ATF_REQUIRE_INTEQ(get_route_nhops(&ss, &nw, dst), orig);

		/* Append another nexthop group */
		error = send_mpath_route(&ss, &nw, dst, NLM_F_APPEND, gw, orig,
		    add);
		ATF_CHECK_INTEQ(error, 0);
		ATF_CHECK_INTEQ(get_route_nhops(&ss, &nw, dst), orig + add);

		/* A group with a nexthop of the route can't be merged */
		error = send_mpath_route(&ss, &nw, dst, NLM_F_APPEND, gw,
		    orig + add - 1, 2);
		ATF_CHECK_INTEQ(error, EEXIST);
		ATF_CHECK_INTEQ(get_route_nhops(&ss, &nw, dst), orig + add);

		cleanup_route_by_dst(&ss, &nw, dst);
	}
}

ATF_TC(rtnl_nhop_merge_nhgrp);
ATF_TC_HEAD(rtnl_nhop_merge_nhgrp, tc)
{
	atf_tc_set_md_var(tc, "descr", "test merge of a nexthop group into a single nexthop using netlink");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "netlink");
}

ATF_TC_BODY(rtnl_nhop_merge_nhgrp, tc)
{
	struct snl_state ss;
	struct snl_writer nw;
	struct nlmsghdr *hdr, *rx_hdr;
	struct in_addr gw1;
	struct snl_errmsg_data e = {};
	char *dst = "198.18.2.0";
	int error;

	ATF_REQUIRE_MSG(snl_init(&ss, NETLINK_ROUTE), "snl_init() failed");

	inet_pton(AF_INET, "127.0.4.1", &gw1);

	/* Create new route with single nhop */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_NEWROUTE)) != NULL);
	hdr->nlmsg_flags |= NLM_F_CREATE;
	ATF_REQUIRE(prepare_rtm_by_dst(&nw, dst) != NULL);
	snl_add_msg_attr_ip4(&nw, RTA_GATEWAY, &gw1);
	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_REQUIRE(snl_parse_errmsg(&ss, rx_hdr, &e));
	ATF_REQUIRE_INTEQ(e.error, 0);
	ATF_REQUIRE_INTEQ(get_route_nhops(&ss, &nw, dst), 0);

	/* Append a nexthop group with 127.0.4.2 and 127.0.4.3 */
	error = send_mpath_route(&ss, &nw, dst, NLM_F_APPEND, "127.0.4.1", 1,
	    2);
	ATF_CHECK_INTEQ(error, 0);
	ATF_CHECK_INTEQ(get_route_nhops(&ss, &nw, dst), 3);

	cleanup_route_by_dst(&ss, &nw, dst);
}

ATF_TC(rtnl_nhgrp_merge_max);
ATF_TC_HEAD(rtnl_nhgrp_merge_max, tc)
{
	atf_tc_set_md_var(tc, "descr", "test merge of nexthop groups up to the maximum multipath width using netlink");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "netlink");
}

ATF_TC_BODY(rtnl_nhgrp_merge_max, tc)
{
	struct snl_state ss;
	struct snl_writer nw;
	char *dst = "198.18.3.0";
	const char *gw = "127.0.5.1";
	const int max_nhops = 64;	/* RIB_MAX_MPATH_WIDTH */
	const int step = 8;
	int error, nhops;

	ATF_REQUIRE_MSG(snl_init(&ss, NETLINK_ROUTE), "snl_init() failed");

	/* Create new multipath route */
	error = send_mpath_route(&ss, &nw, dst, NLM_F_CREATE, gw, 0, step);
	ATF_REQUIRE_INTEQ(error, 0);

	/* Append nexthop groups until the route is full */
	for (nhops = step; nhops < max_nhops; nhops += step) {
		error = send_mpath_route(&ss, &nw, dst, NLM_F_APPEND, gw,
		    nhops, step);
		ATF_REQUIRE_INTEQ(error, 0);
		ATF_REQUIRE_INTEQ(get_route_nhops(&ss, &nw, dst),
		    nhops + step);
	}

	/* One more group doesn't fit */
	error = send_mpath_route(&ss, &nw, dst, NLM_F_APPEND, gw, nhops, step);
	ATF_CHECK_INTEQ(error, E2BIG);
	ATF_CHECK_INTEQ(get_route_nhops(&ss, &nw, dst), max_nhops);

	cleanup_route_by_dst(&ss, &nw, dst);
}

static int
send_request(struct snl_state *ss, struct snl_writer *nw)
{
	struct nlmsghdr *hdr, *rx_hdr;
	struct snl_errmsg_data e = {};

	ATF_REQUIRE((hdr = snl_finalize_msg(nw)) != NULL);
	ATF_REQUIRE(snl_send_message(ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(ss, hdr->nlmsg_seq)) != NULL);
	ATF_REQUIRE(snl_parse_errmsg(ss, rx_hdr, &e));

	return (e.error);
}

static struct nhmsg *
prepare_nhm_by_id(struct snl_writer *nw, uint32_t id)
{
	struct nhmsg *nhm;

	nhm = snl_reserve_msg_object(nw, struct nhmsg);
	if (nhm == NULL)
		return (NULL);

	nhm->nh_family = AF_INET;
	nhm->nh_protocol = RTPROT_STATIC;
	snl_add_msg_attr_u32(nw, NHA_ID, id);

	return (nhm);
}

/* Creates the nexthop object @id with gateway @gw reachable via lo0. */
static int
create_nhop_object(struct snl_state *ss, uint32_t id, char *gw)
{
	struct snl_writer nw;
	struct nlmsghdr *hdr;
	struct in_addr in_gw;

	inet_pton(AF_INET, gw, &in_gw);
	snl_init_writer(ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_NEWNEXTHOP)) != NULL);
	hdr->nlmsg_flags |= NLM_F_CREATE;
	ATF_REQUIRE(prepare_nhm_by_id(&nw, id) != NULL);
	snl_add_msg_attr_u32(&nw, NHA_OIF, if_nametoindex("lo0"));
	snl_add_msg_attr_ip4(&nw, NHA_GATEWAY, &in_gw);

	return (send_request(ss, &nw));
}

/* Creates the nexthop group object @id out of @count members in @grp. */
static int
create_nhgrp_object(struct snl_state *ss, uint32_t id, struct nexthop_grp *grp,
    int count)
{
	struct snl_writer nw;
	struct nlmsghdr *hdr;

	snl_init_writer(ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_NEWNEXTHOP)) != NULL);
	hdr->nlmsg_flags |= NLM_F_CREATE;
	ATF_REQUIRE(prepare_nhm_by_id(&nw, id) != NULL);
	snl_add_msg_attr(&nw, NHA_GROUP, sizeof(*grp) * count, grp);

	return (send_request(ss, &nw));
}

static void
cleanup_nhop_object(struct snl_state *ss, uint32_t id)
{
	struct snl_writer nw;

	snl_init_writer(ss, &nw);
	ATF_REQUIRE(snl_create_msg_request(&nw, RTM_DELNEXTHOP) != NULL);
	ATF_REQUIRE(prepare_nhm_by_id(&nw, id) != NULL);
	send_request(ss, &nw);
}

/*
 * Creates a nexthop group object of two nexthops with weights @w1 and @w2,
 * installs a route using it and stores the weights reported back for the
 * route in @rw1 and @rw2, lowest first.
 */
static void
nhgrp_object_weights(uint32_t base_id, char *dst, char *gw1, char *gw2,
    uint8_t w1, uint8_t w2, uint8_t *rw1, uint8_t *rw2)
{
	struct snl_state ss;
	struct snl_writer nw;
	struct nlmsghdr *hdr, *rx_hdr;
	struct snl_parsed_route r = { .rtax_weight = RT_DEFAULT_WEIGHT };
	struct rta_mpath_nh *nh1, *nh2;
	struct nexthop_grp grp[2] = {
		{ .id = base_id, .weight = w1 },
		{ .id = base_id + 1, .weight = w2 },
	};
	uint32_t grp_id = base_id + 2;

	ATF_REQUIRE_MSG(snl_init(&ss, NETLINK_ROUTE), "snl_init() failed");

	ATF_REQUIRE_INTEQ(create_nhop_object(&ss, grp[0].id, gw1), 0);
	ATF_REQUIRE_INTEQ(create_nhop_object(&ss, grp[1].id, gw2), 0);
	ATF_REQUIRE_INTEQ(create_nhgrp_object(&ss, grp_id, grp, nitems(grp)), 0);

	/* Create new route using the nexthop group object */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_NEWROUTE)) != NULL);
	hdr->nlmsg_flags |= NLM_F_CREATE;
	ATF_REQUIRE(prepare_rtm_by_dst(&nw, dst) != NULL);
	snl_add_msg_attr_u32(&nw, RTA_NH_ID, grp_id);
	ATF_REQUIRE_INTEQ(send_request(&ss, &nw), 0);

	/* Get route and check for its nexthop group */
	snl_init_writer(&ss, &nw);
	ATF_REQUIRE((hdr = snl_create_msg_request(&nw, RTM_GETROUTE)) != NULL);
	ATF_REQUIRE(prepare_rtm_by_dst(&nw, dst) != NULL);
	ATF_REQUIRE((hdr = snl_finalize_msg(&nw)) != NULL);
	ATF_REQUIRE(snl_send_message(&ss, hdr));
	ATF_REQUIRE((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) != NULL);
	ATF_REQUIRE(snl_parse_nlmsg(&ss, rx_hdr, &snl_rtm_route_parser, &r));
	ATF_CHECK_INTEQ(r.rta_nh_id, grp_id);
	ATF_REQUIRE_INTEQ(r.rta_multipath.count, 2);

	nh1 = r.rta_multipath.items[0];
	nh2 = r.rta_multipath.items[1];
	*rw1 = MIN(nh1->rtnh_weight, nh2->rtnh_weight);
	*rw2 = MAX(nh1->rtnh_weight, nh2->rtnh_weight);

	cleanup_route_by_dst(&ss, &nw, dst);
	cleanup_nhop_object(&ss, grp_id);
	cleanup_nhop_object(&ss, grp[1].id);
	cleanup_nhop_object(&ss, grp[0].id);
}

ATF_TC(rtnl_nhgrp_one_zero_weight);
ATF_TC_HEAD(rtnl_nhgrp_one_zero_weight, tc)
{
	atf_tc_set_md_var(tc, "descr", "test NHA_GROUP with one weight unset using netlink");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "netlink");
}

ATF_TC_BODY(rtnl_nhgrp_one_zero_weight, tc)
{
	uint8_t w1, w2;

	/* Only the unset weight is replaced by the default one */
	nhgrp_object_weights(64011, "198.18.2.0", "127.0.4.1", "127.0.4.2",
	    0, 3, &w1, &w2);
	ATF_CHECK_INTEQ(w1, RT_DEFAULT_WEIGHT);
	ATF_CHECK_INTEQ(w2, 3);
}

ATF_TC(rtnl_nhgrp_weights);
ATF_TC_HEAD(rtnl_nhgrp_weights, tc)
{
	atf_tc_set_md_var(tc, "descr", "test NHA_GROUP keeps the provided weights using netlink");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "netlink");
}

ATF_TC_BODY(rtnl_nhgrp_weights, tc)
{
	uint8_t w1, w2;

	nhgrp_object_weights(64021, "198.18.3.0", "127.0.5.1", "127.0.5.2",
	    2, 5, &w1, &w2);
	ATF_CHECK_INTEQ(w1, 2);
	ATF_CHECK_INTEQ(w2, 5);
}

ATF_TC(rtnl_route_origins);
ATF_TC_HEAD(rtnl_route_origins, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Keep each prefix's route origin when two protocols use one gateway");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "netlink");
}

ATF_TC_BODY(rtnl_route_origins, tc)
{
	char *prefix[] = { "198.51.100.0", "203.0.113.0" };
	const uint8_t origin[] = { RTPROT_BIRD, RTPROT_ZEBRA };
	struct snl_state ss;
	struct snl_writer nw;
	struct nlmsghdr *hdr, *reply;
	struct rtmsg *rtm;
	struct in_addr gw;

	ATF_REQUIRE(snl_init(&ss, NETLINK_ROUTE));
	ATF_REQUIRE_INTEQ(inet_pton(AF_INET, "127.0.0.2", &gw), 1);
	for (size_t i = 0; i < nitems(prefix); i++) {
		snl_init_writer(&ss, &nw);
		hdr = snl_create_msg_request(&nw, RTM_NEWROUTE);
		ATF_REQUIRE(hdr != NULL);
		hdr->nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
		rtm = prepare_rtm_by_dst(&nw, prefix[i]);
		ATF_REQUIRE(rtm != NULL);
		rtm->rtm_protocol = origin[i];
		snl_add_msg_attr_ip4(&nw, RTA_GATEWAY, &gw);
		ATF_REQUIRE_INTEQ(send_request(&ss, &nw), 0);
	}
	for (size_t i = 0; i < nitems(prefix); i++) {
		struct snl_parsed_route route = {};
		struct sockaddr_in *dst;
		struct in_addr expected;

		snl_init_writer(&ss, &nw);
		ATF_REQUIRE(snl_create_msg_request(&nw, RTM_GETROUTE) != NULL);
		rtm = prepare_rtm_by_dst(&nw, prefix[i]);
		ATF_REQUIRE(rtm != NULL);
		rtm->rtm_flags = RTM_F_PREFIX;
		hdr = snl_finalize_msg(&nw);
		ATF_REQUIRE(hdr != NULL);
		ATF_REQUIRE(snl_send_message(&ss, hdr));
		reply = snl_read_reply(&ss, hdr->nlmsg_seq);
		ATF_REQUIRE(reply != NULL && reply->nlmsg_type == RTM_NEWROUTE);
		ATF_REQUIRE(snl_parse_nlmsg(&ss, reply, &snl_rtm_route_parser,
		    &route));
		ATF_REQUIRE_INTEQ(route.rtm_dst_len, 24);
		ATF_REQUIRE(route.rta_dst != NULL);
		ATF_REQUIRE_INTEQ(route.rta_dst->sa_family, AF_INET);
		dst = (struct sockaddr_in *)route.rta_dst;
		ATF_REQUIRE_INTEQ(inet_pton(AF_INET, prefix[i], &expected), 1);
		ATF_REQUIRE_INTEQ(dst->sin_addr.s_addr, expected.s_addr);
		ATF_CHECK_MSG(route.rtm_protocol == origin[i],
		    "%s/24 returned origin %u, expected %u", prefix[i],
		    route.rtm_protocol, origin[i]);
	}
	snl_free(&ss);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, rtnl_nhgrp);
	ATF_TP_ADD_TC(tp, rtnl_nhgrp_expire);
	ATF_TP_ADD_TC(tp, rtnl_nhop_merge);
	ATF_TP_ADD_TC(tp, rtnl_nhop_merge_nhgrp);
	ATF_TP_ADD_TC(tp, rtnl_nhgrp_merge);
	ATF_TP_ADD_TC(tp, rtnl_nhgrp_merge_max);
	ATF_TP_ADD_TC(tp, rtnl_nhgrp_big_nhops);

	ATF_TP_ADD_TC(tp, rtnl_nhgrp_one_zero_weight);
	ATF_TP_ADD_TC(tp, rtnl_nhgrp_weights);
	ATF_TP_ADD_TC(tp, rtnl_route_origins);

	return (atf_no_error());
}
