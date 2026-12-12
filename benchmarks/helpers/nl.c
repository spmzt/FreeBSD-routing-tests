#include <sys/param.h>
#include <sys/socket.h>

#include <net/if.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_route.h>
#include <netlink/netlink_snl_route_parsers.h>

#include <err.h>
#include <errno.h>
#include <string.h>

#include "paths.h"
static struct snl_state ss;

static bool
same_address(const struct sockaddr *a, const union address *b)
{
	if (!a || a->sa_family != b->sa.sa_family)
		return (false);
	if (a->sa_family == AF_INET)
		return (((const struct sockaddr_in *)a)->sin_addr.s_addr ==
		    b->v4.sin_addr.s_addr);
	return (memcmp(&((const struct sockaddr_in6 *)a)->sin6_addr,
		    &b->v6.sin6_addr, 16) == 0);
}

void
nl_open_bench(void)
{
	struct timeval timeout = { .tv_sec = 5 };
	if (!snl_init(&ss, NETLINK_ROUTE) ||
	    setsockopt(ss.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
		sizeof(timeout)) < 0)
		err(1, "netlink socket");
}

static void
put_addr(struct snl_writer *w, int type, const union address *a)
{
	if (a->sa.sa_family == AF_INET)
		snl_add_msg_attr_ip4(w, type, &a->v4.sin_addr);
	else
		snl_add_msg_attr_ip6(w, type, &a->v6.sin6_addr);
}

void
nl_op_bench(enum operation op, const union address *dst,
    const union address *gw, unsigned int metric, unsigned int weight)
{
	static const int types[] = { RTM_NEWROUTE, RTM_NEWROUTE, RTM_GETROUTE,
		RTM_NEWROUTE, RTM_DELROUTE };
	struct snl_writer w;
	struct snl_errmsg_data error = { 0 };
	snl_init_writer(&ss, &w);
	struct nlmsghdr *h = snl_create_msg_request(&w, types[op]);
	if (!h)
		errx(1, "allocate netlink request");
	if (op == ADD)
#ifdef ROUTE_UPSERT
		h->nlmsg_flags |= NLM_F_CREATE | NLM_F_REPLACE;
#else
		h->nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
#endif
	if (op == APPEND)
		h->nlmsg_flags |= NLM_F_APPEND | NLM_F_CREATE;
	if (op == UPDATE)
#ifdef ROUTE_UPSERT
		h->nlmsg_flags |= NLM_F_CREATE | NLM_F_REPLACE;
#else
		h->nlmsg_flags |= NLM_F_REPLACE;
#endif
	if (op == GET)
		h->nlmsg_flags &= ~NLM_F_ACK;
	struct rtmsg *m = snl_reserve_msg_object(&w, struct rtmsg);
	if (!m)
		errx(1, "allocate route header");
	m->rtm_family = dst->sa.sa_family;
	m->rtm_dst_len = m->rtm_family == AF_INET ? 32 : 128;
	if (op != GET) {
		m->rtm_protocol = RTPROT_STATIC;
		m->rtm_type = RTN_UNICAST;
	}
	put_addr(&w, NL_RTA_DST, dst);
	if (gw != NULL)
		put_addr(&w, NL_RTA_GATEWAY, gw);
	if (metric)
		snl_add_msg_attr_u32(&w, NL_RTA_PRIORITY, metric);
	if (weight)
		snl_add_msg_attr_u32(&w, NL_RTA_WEIGHT, weight);
	h = snl_finalize_msg(&w);
	if (h == NULL || !snl_send_message(&ss, h))
		err(1, "send netlink route request");
	uint32_t seq = h->nlmsg_seq;
	if (op == GET) {
		struct snl_parsed_route route = { 0 };
		h = snl_read_reply(&ss, seq);
		if (h == NULL || h->nlmsg_type != RTM_NEWROUTE ||
		    !snl_parse_nlmsg(&ss, h, &snl_rtm_route_parser, &route) ||
		    !same_address(route.rta_dst, dst))
			errx(1,
			    "netlink GET returned an error or another destination");
	} else if (!snl_read_reply_code(&ss, seq, &error))
		errc(1, error.error ? error.error : EPROTO, "netlink type %d",
		    types[op]);
	snl_clear_lb(&ss);
}

/* Independently check a sample of prefixes outside the counter and timer gates.
 */
void
nl_check(const union address *dst, const union address *gateways,
    const unsigned *metrics, const unsigned *weights, unsigned count)
{
	struct snl_writer w;
	struct snl_parsed_route r = { 0 };
	snl_init_writer(&ss, &w);
	struct nlmsghdr *h = snl_create_msg_request(&w, RTM_GETROUTE);
	if (!h)
		errx(1, "allocate verification request");
	h->nlmsg_flags &= ~NLM_F_ACK;
	struct rtmsg *m = snl_reserve_msg_object(&w, struct rtmsg);
	if (!m)
		errx(1, "reserve verification header");
	m->rtm_family = dst->sa.sa_family;
	m->rtm_flags = RTM_F_PREFIX;
	m->rtm_dst_len = m->rtm_family == AF_INET ? 32 : 128;
	put_addr(&w, NL_RTA_DST, dst);
	h = snl_finalize_msg(&w);
	if (!h || !snl_send_message(&ss, h))
		err(1, "verify send");
	h = snl_read_reply(&ss, h->nlmsg_seq);
	if (!count) {
		struct snl_errmsg_data e = { 0 };
		if (!h || h->nlmsg_type != NLMSG_ERROR ||
		    !snl_parse_errmsg(&ss, h, &e) ||
		    (e.error != ESRCH && e.error != ENOENT))
			errx(1,
			    "deleted prefix still present or unexpected verification error");
	} else {
		if (!h || h->nlmsg_type != RTM_NEWROUTE ||
		    !snl_parse_nlmsg(&ss, h, &snl_rtm_route_parser, &r) ||
		    !same_address(r.rta_dst, dst) ||
		    r.rta_multipath.count != (count == 1 ? 0 : count))
			errx(1,
			    "unexpected route or member count (expected %u)",
			    count);
		uint64_t seen = 0;
		for (unsigned i = 0; i < count; i++) {
			struct rta_mpath_nh *member = count > 1 ?
			    r.rta_multipath.items[i] :
			    NULL;
			unsigned weight = member ?
			    member->rtnh_weight :
			    (r.rtax_weight ? r.rtax_weight : 1);
			unsigned metric = member ? member->rta_metric :
						   r.rta_metric;
			const struct sockaddr *gw = member ? member->gw :
							     r.rta_gw;
			unsigned j;
			for (j = 0; j < count; j++)
				if (!(seen & (UINT64_C(1) << j)) &&
				    same_address(gw, &gateways[j]) &&
				    weight == weights[j] &&
				    metric == (metrics[j] ? metrics[j] : 1))
					break;
			if (j == count)
				errx(1, "unexpected path weight %u metric %u",
				    weight, metric);
			seen |= UINT64_C(1) << j;
		}
	}
	snl_clear_lb(&ss);
}

void
nl_dump_bench(int af, unsigned count, unsigned width)
{
	struct snl_writer w;
	struct snl_errmsg_data e = { 0 };
	snl_init_writer(&ss, &w);
	struct nlmsghdr *h = snl_create_msg_request(&w, RTM_GETROUTE);
	if (!h)
		errx(1, "dump request");
	h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	struct rtmsg *rtm = snl_reserve_msg_object(&w, struct rtmsg);
	if (!rtm)
		errx(1, "dump header");
	rtm->rtm_family = af;
	h = snl_finalize_msg(&w);
	if (!h || !snl_send_message(&ss, h))
		err(1, "send dump");
	uint32_t seq = h->nlmsg_seq;
	unsigned prefixes = 0;
	bool done = false;
	while ((h = snl_read_reply(&ss, seq)) != NULL) {
		if (h->nlmsg_flags & NLM_F_DUMP_INTR)
			errx(1, "interrupted route dump");
		if (h->nlmsg_type == NLMSG_DONE) {
			if (h->nlmsg_len < NLMSG_LENGTH(sizeof(int)) ||
			    *(const int *)NLMSG_DATA(h) != 0)
				errx(1, "dump completion error");
			done = true;
			break;
		}
		if (h->nlmsg_type == NLMSG_ERROR &&
		    snl_parse_errmsg(&ss, h, &e))
			errc(1, e.error, "dump");
		struct snl_parsed_route r = { 0 };
		if (h->nlmsg_type != RTM_NEWROUTE ||
		    !snl_parse_nlmsg(&ss, h, &snl_rtm_route_parser, &r))
			errx(1, "invalid dump entry");
		unsigned index;
		if (r.rta_dst && r.rtm_dst_len == (af == AF_INET ? 32 : 128) &&
		    bench_index(r.rta_dst, count, &index)) {
			if (r.rta_multipath.count != (width > 1 ? width : 0))
				errx(1, "dump member count");
			prefixes++;
		}
		snl_clear_lb(&ss);
	}
	if (!done || prefixes != count)
		errx(1, "incomplete netlink table dump");
	snl_clear_lb(&ss);
}

void
nl_lookup(const union address *dst, unsigned plen, bool exact,
    const union address *expected, unsigned expected_plen,
    const union address *gateway)
{
	struct snl_parsed_route route = { 0 };
	struct snl_errmsg_data e = { 0 };
	struct snl_writer writer;
	snl_init_writer(&ss, &writer);
	struct nlmsghdr *h = snl_create_msg_request(&writer, RTM_GETROUTE);
	struct rtmsg *m = snl_reserve_msg_object(&writer, struct rtmsg);
	if (h == NULL || m == NULL)
		errx(1, "allocate GET");
	h->nlmsg_flags &= ~NLM_F_ACK;
	m->rtm_family = dst->sa.sa_family;
	m->rtm_dst_len = plen;
	m->rtm_flags = exact ? RTM_F_PREFIX : 0;
	put_addr(&writer, NL_RTA_DST, dst);
	h = snl_finalize_msg(&writer);
	if (h == NULL || !snl_send_message(&ss, h))
		err(1, "send GET");
	h = snl_read_reply(&ss, h->nlmsg_seq);
	if (expected == NULL) {
		if (h == NULL || h->nlmsg_type != NLMSG_ERROR ||
		    !snl_parse_errmsg(&ss, h, &e) || e.error != ESRCH)
			errx(1, "GET expected ESRCH (error %u)", e.error);
	} else if (h == NULL || h->nlmsg_type != RTM_NEWROUTE ||
	    !snl_parse_nlmsg(&ss, h, &snl_rtm_route_parser, &route) ||
	    !same_address(route.rta_dst, expected) ||
	    route.rtm_dst_len != expected_plen ||
	    (gateway != NULL && !same_address(route.rta_gw, gateway))) {
		errx(1,
		    "GET returned unexpected destination, prefix length, or gateway");
	}
	snl_clear_lb(&ss);
}
