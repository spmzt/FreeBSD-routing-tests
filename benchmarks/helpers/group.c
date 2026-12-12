/* Reuse the verified prefix generator, gated phases and sample verification. */
#define main standard_crud_main
#include "control.c"
#undef main
#include <net/if.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_route.h>

static struct snl_state bulk_ss;
static int members;
static unsigned metrics[64], weights[64];
static bool use_nl;

static void
group_op(enum operation op, const union address *dst, const union address *gw,
    unsigned metric, unsigned weight)
{
	if (!use_nl) {
		rs_op_bench(op, dst, gw, metric, weight);
		return;
	}
	if (op != ADD && op != UPDATE) {
		nl_op_bench(op, dst, gw, metric, weight);
		return;
	}
	struct snl_writer w;
	struct snl_errmsg_data error = { 0 };
	snl_init_writer(&bulk_ss, &w);
	struct nlmsghdr *h = snl_create_msg_request(&w, RTM_NEWROUTE);
	if (!h)
		errx(1, "allocate group message");
	h->nlmsg_flags |= op == ADD ? NLM_F_CREATE | NLM_F_EXCL : NLM_F_REPLACE;
	struct rtmsg *m = snl_reserve_msg_object(&w, struct rtmsg);
	if (!m)
		errx(1, "group route header");
	m->rtm_family = family;
	m->rtm_dst_len = family == AF_INET ? 32 : 128;
	m->rtm_protocol = RTPROT_STATIC;
	m->rtm_type = RTN_UNICAST;
	size_t len = family == AF_INET ? 4 : 16;
	const void *da = family == AF_INET ? (const void *)&dst->v4.sin_addr :
					     (const void *)&dst->v6.sin6_addr;
	snl_add_msg_attr(&w, NL_RTA_DST, len, da);
	if (metric)
		snl_add_msg_attr_u32(&w, NL_RTA_PRIORITY, metric);
	union {
		struct rtnexthop align;
		unsigned char bytes[4096];
	} data = { 0 };
	size_t off = 0;
	for (int i = 0; i < members; i++) {
		struct rtnexthop *nh = (void *)(data.bytes + off);
		struct nlattr *a = (void *)(nh + 1);
		a->nla_type = NL_RTA_GATEWAY;
		a->nla_len = sizeof(*a) + len;
		memcpy(a + 1,
		    family == AF_INET ? (void *)&gateways[i].v4.sin_addr :
					(void *)&gateways[i].v6.sin6_addr,
		    len);
		nh->rtnh_hops = weights[i];
		nh->rtnh_len = sizeof(*nh) + NLA_ALIGN(a->nla_len);
		off += nh->rtnh_len;
	}
	snl_add_msg_attr(&w, NL_RTA_MULTIPATH, off, data.bytes);
	h = snl_finalize_msg(&w);
	if (!h || !snl_send_message(&bulk_ss, h))
		err(1, "send group");
	if (!snl_read_reply_code(&bulk_ss, h->nlmsg_seq, &error))
		errc(1, error.error ? error.error : EPROTO,
		    "atomic group operation");
	snl_clear_lb(&bulk_ss);
}

int
main(int argc, char **argv)
{
	char host[MAXHOSTNAMELEN];
	if (argc != 9 || gethostname(host, sizeof(host)) ||
	    strcmp(host, "nhgrp-bench"))
		errx(1, "expected private route benchmark VNET");
	use_nl = !strcmp(argv[1], "nl");
	family = atoi(argv[2]) == 4 ? AF_INET : AF_INET6;
	count = atoi(argv[3]);
	members = atoi(argv[4]);
	unsigned metric = atoi(argv[5]), new_metric = metric == 20 ? 1 : 20;
	if (count <= 0 || count > 1000000 || members < 1 || members > 64 ||
	    atoi(argv[6]) != 1)
		errx(1, "unsupported group dimensions");
	latency = !strcmp(argv[8], "latency");
	if (latency && (samples = calloc(count, sizeof(*samples))) == NULL)
		err(1, "samples");
	nl_open_bench();
	if (use_nl) {
		if (!snl_init(&bulk_ss, NETLINK_ROUTE))
			err(1, "netlink group writer");
	} else
		rs_open_bench(family);
	send_op = group_op;
	printf("WORKER %d\n", getpid());
	for (int j = 0; j < members; j++) {
		gateways[j] = address(true, j);
		metrics[j] = metric;
		weights[j] = !strcmp(argv[7], "weighted") ? 1 + j % 8 : 1;
	}
	if (use_nl) {
		phase("nl-add-whole-group", ADD, -1, metric, 0);
		check(gateways, metrics, weights, members);
		phase("nl-get-whole-group", GET, -1, 0, 0);
		for (int j = 0; j < members; j++) {
			metrics[j] = new_metric;
			weights[j]++;
		}
		phase("nl-replace-group-metric-weights", UPDATE, -1, new_metric,
		    0);
	} else {
		for (int j = 0; j < members; j++)
			phase("rs-add-for-metric-change", j == 0 ? ADD : APPEND,
			    j, metric, weights[j]);
		check(gateways, metrics, weights, members);
		metrics[0] = new_metric;
		phase("rs-change-member-metric", UPDATE, 0, new_metric, 0);
	}
	check(gateways, metrics, weights, members);
	for (int j = members - 1; j >= 0; j--)
		phase("delete-after-metric-change", DEL, j,
		    use_nl ? metrics[j] : 0, 0);
	check(gateways, metrics, weights, 0);
	puts("COMPLETE");
	return (0);
}
