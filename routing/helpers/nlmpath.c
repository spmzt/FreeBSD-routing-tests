/*
 * Add an IPv4 /24 route with RTA_MULTIPATH via
 * netlink. Each gateway is IPv4 (RTA_GATEWAY) or IPv6 (RTA_VIA).
 *
 * usage: nlmpath <dst> <gw> [gw ...]
 */
#include <sys/param.h>
#include <sys/socket.h>

#include <net/route.h>
#include <netinet/in.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_route.h>

#include <arpa/inet.h>
#include <err.h>
#include <stdio.h>
#include <string.h>

int
main(int argc, char **argv)
{
	struct snl_state ss;
	struct snl_writer nw;
	struct nlmsghdr *hdr, *rx_hdr;
	struct snl_errmsg_data e = {};
	struct rtmsg *rtm;
	struct rtnexthop *rtnh;
	struct in_addr dst;
	int off, off2, flags = NLM_F_CREATE | NLM_F_EXCL;

	/* -a: append the group to an existing route (NLM_F_APPEND) */
	if (argc > 1 && strcmp(argv[1], "-a") == 0) {
		flags = NLM_F_APPEND;
		argv++;
		argc--;
	}
	if (argc < 3)
		errx(2, "usage: nlmpath [-a] <dst> <gw> [gw ...]");
	if (!snl_init(&ss, NETLINK_ROUTE))
		err(1, "snl_init");
	if (inet_pton(AF_INET, argv[1], &dst) != 1)
		errx(2, "bad dst");

	snl_init_writer(&ss, &nw);
	hdr = snl_create_msg_request(&nw, RTM_NEWROUTE);
	hdr->nlmsg_flags |= flags;
	rtm = snl_reserve_msg_object(&nw, struct rtmsg);
	rtm->rtm_family = AF_INET;
	rtm->rtm_protocol = RTPROT_STATIC;
	rtm->rtm_type = RTN_UNICAST;
	rtm->rtm_dst_len = 24;
	rtm->rtm_flags = RTF_GATEWAY;
	snl_add_msg_attr_ip4(&nw, RTA_DST, &dst);

	off = snl_add_msg_attr_nested(&nw, RTA_MULTIPATH);
	for (int i = 2; i < argc; i++) {
		struct in_addr gw4;
		struct sockaddr_in6 gw6 = {
			.sin6_family = AF_INET6,
			.sin6_len = sizeof(gw6),
		};

		off2 = snl_get_msg_offset(&nw);
		rtnh = snl_reserve_msg_object(&nw, struct rtnexthop);
		rtnh->rtnh_flags = 0;
		rtnh->rtnh_hops = 1;
		rtnh->rtnh_ifindex = 0;
		if (inet_pton(AF_INET, argv[i], &gw4) == 1)
			snl_add_msg_attr_ip4(&nw, RTA_GATEWAY, &gw4);
		else if (inet_pton(AF_INET6, argv[i], &gw6.sin6_addr) == 1)
			snl_add_msg_attr_ipvia(&nw, RTA_VIA,
			    (struct sockaddr *)&gw6);
		else
			errx(2, "bad gw %s", argv[i]);
		rtnh = snl_restore_msg_offset(&nw, off2, struct rtnexthop);
		rtnh->rtnh_len = snl_get_msg_offset(&nw) - off2;
	}
	snl_end_attr_nested(&nw, off);

	if ((hdr = snl_finalize_msg(&nw)) == NULL ||
	    !snl_send_message(&ss, hdr))
		err(1, "send");
	if ((rx_hdr = snl_read_reply(&ss, hdr->nlmsg_seq)) == NULL)
		err(1, "read");
	snl_parse_errmsg(&ss, rx_hdr, &e);
	printf("RTM_NEWROUTE %s/24 mpath:", argv[1]);
	for (int i = 2; i < argc; i++)
		printf(" %s", argv[i]);
	printf(" -> error %d (%s)%s%s\n", e.error,
	    e.error ? strerror(e.error) : "ok", e.error_str ? " msg: " : "",
	    e.error_str ? e.error_str : "");
	return (e.error != 0);
}
