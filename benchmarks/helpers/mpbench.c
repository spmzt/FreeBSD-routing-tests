/*
 * mpbench: control-plane benchmark for nexthop groups.
 *
 * Expects two interfaces in the current vnet:
 *   <ifE> with 192.0.2.1/24, gateways are 192.0.2.(2 + j)
 *   <ifF> with 203.0.113.1/24, gateways are 203.0.113.(2 + k)
 *
 * usage: mpbench ecmp  <N> <rounds> <w1> <w2>
 *        mpbench mixed <N> <rounds>
 *        mpbench wide  <K> <rounds> <mix>
 *        mpbench event <ifF> <G> <rounds> <mix>
 *
 * ecmp:  N prefixes with two paths of weights w1 and w2.
 * mixed: N prefixes with weights 3 and 5 at metric 1 and a backup path
 *        at metric 2.
 * wide:  one prefix growing to K paths one by one, then shrinking again.
 *        mix=1 puts every second path at metric 2.
 * event: G prefixes, each with its own group over both interfaces, then
 *        times taking <ifF> down and up, which recompiles every group.
 *        mix=1 adds a backup path at metric 2 to every group.
 *
 * Every route operation is a synchronous routing socket request.
 * Prints nanoseconds per operation.
 */
#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>

#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>

#include <err.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define BASE_DST 0x0a000001		/* 10.0.0.1 */
#define GW_E(j)	 (0xc0000200 + 2 + (j)) /* 192.0.2.(2+j) */
#define GW_F(k)	 (0xcb007100 + 2 + (k)) /* 203.0.113.(2+k) */

static int rs;

static uint64_t
now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC_PRECISE, &ts);
	return ((uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec);
}

static void
rt_op(int cmd, uint32_t dst, uint32_t gw, uint32_t weight, uint32_t metric)
{
	static int seq;
	struct {
		struct rt_msghdr rtm;
		struct sockaddr_in dst;
		struct sockaddr_in gw;
	} m;

	memset(&m, 0, sizeof(m));
	m.rtm.rtm_msglen = sizeof(m);
	m.rtm.rtm_version = RTM_VERSION;
	m.rtm.rtm_type = cmd;
	m.rtm.rtm_flags = RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC;
	m.rtm.rtm_addrs = RTA_DST | RTA_GATEWAY;
	m.rtm.rtm_seq = ++seq;
	if (weight != 0) {
		m.rtm.rtm_inits |= RTV_WEIGHT;
		m.rtm.rtm_rmx.rmx_weight = weight;
	}
	if (metric != 0) {
		m.rtm.rtm_inits |= RTV_METRIC;
		m.rtm.rtm_rmx.rmx_metric = metric;
	}
	m.dst.sin_len = sizeof(m.dst);
	m.dst.sin_family = AF_INET;
	m.dst.sin_addr.s_addr = htonl(dst);
	m.gw.sin_len = sizeof(m.gw);
	m.gw.sin_family = AF_INET;
	m.gw.sin_addr.s_addr = htonl(gw);

	if (write(rs, &m, sizeof(m)) != sizeof(m))
		err(1, "%s dst %#x gw %#x",
		    cmd == RTM_ADD ? "RTM_ADD" : "RTM_DELETE", dst, gw);
}

#define PHASE(_name, _n, _code)                            \
	do {                                               \
		uint64_t _t0 = now_ns();                   \
		for (int i = 0; i < (_n); i++) {           \
			_code;                             \
		}                                          \
		printf(" %s %ju", _name,                   \
		    (uintmax_t)((now_ns() - _t0) / (_n))); \
	} while (0)

static void
bench_ecmp(const char *name, int n, int rounds, uint32_t w1, uint32_t w2)
{
	for (int r = 0; r < rounds; r++) {
		printf("%s round %d", name, r);
		PHASE("add1", n, rt_op(RTM_ADD, BASE_DST + i, GW_E(0), w1, 1));
		PHASE("add2", n, rt_op(RTM_ADD, BASE_DST + i, GW_E(1), w2, 1));
		PHASE("del2", n,
		    rt_op(RTM_DELETE, BASE_DST + i, GW_E(1), 0, 0));
		PHASE("del1", n,
		    rt_op(RTM_DELETE, BASE_DST + i, GW_E(0), 0, 0));
		printf("\n");
	}
}

static void
bench_mixed(const char *name, int n, int rounds)
{
	for (int r = 0; r < rounds; r++) {
		printf("%s round %d", name, r);
		PHASE("add1", n, rt_op(RTM_ADD, BASE_DST + i, GW_E(0), 3, 1));
		PHASE("add2", n, rt_op(RTM_ADD, BASE_DST + i, GW_E(1), 5, 1));
		PHASE("add3", n, rt_op(RTM_ADD, BASE_DST + i, GW_E(2), 1, 2));
		PHASE("del3", n,
		    rt_op(RTM_DELETE, BASE_DST + i, GW_E(2), 0, 0));
		PHASE("del2", n,
		    rt_op(RTM_DELETE, BASE_DST + i, GW_E(1), 0, 0));
		PHASE("del1", n,
		    rt_op(RTM_DELETE, BASE_DST + i, GW_E(0), 0, 0));
		printf("\n");
	}
}

static void
bench_wide(const char *name, int k, int rounds, int mix)
{
	if (k < 2 || k > 60)
		errx(1, "K must be 2..60");
	for (int r = 0; r < rounds; r++) {
		printf("%s round %d", name, r);
		PHASE("append", k,
		    rt_op(RTM_ADD, BASE_DST, GW_E(i), 1 + i % 7,
			mix ? 1 + i % 2 : 1));
		PHASE("remove", k,
		    rt_op(RTM_DELETE, BASE_DST, GW_E(k - 1 - i), 0, 0));
		printf("\n");
	}
}

static int
cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return (x < y ? -1 : x > y);
}

static void
set_up(int s, const char *ifname, int up)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0)
		err(1, "SIOCGIFFLAGS");
	if (up)
		ifr.ifr_flags |= IFF_UP;
	else
		ifr.ifr_flags &= ~IFF_UP;
	if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0)
		err(1, "SIOCSIFFLAGS");
}

static void
bench_event(const char *name, const char *iff, int g, int rounds, int mix)
{
	uint64_t *down, *up, t0, t1, t2;
	int s;

	/*
	 * Group i uses gateway j via E with weight wa and gateway k via F
	 * with weight wb. Each (j, k, wa, wb) is a different group.
	 */
	t0 = now_ns();
	for (int i = 0; i < g; i++) {
		int j = i % 32, k = (i / 32) % 32;
		uint32_t wa = 1 + (i / 1024) % 8, wb = 1 + (i / 8192) % 8;

		rt_op(RTM_ADD, BASE_DST + i, GW_E(j), wa, 1);
		rt_op(RTM_ADD, BASE_DST + i, GW_F(k), wb + 2, 1);
		if (mix)
			rt_op(RTM_ADD, BASE_DST + i, GW_E(32 + j % 16), 1, 2);
	}
	t1 = now_ns();
	if (g > 0)
		printf("%s create %ju ns/group\n", name,
		    (uintmax_t)((t1 - t0) / g));
	fflush(stdout);
	/* vmstat reports host allocator totals, including other VNETs. */
	FILE *memory = popen("/usr/bin/vmstat -m", "r");
	if (memory != NULL) {
		char row[256], type[64], inuse[32], used[32];

		while (fgets(row, sizeof(row), memory) != NULL) {
			if (sscanf(row, "%63s %31s %31s", type, inuse, used) ==
				3 &&
			    strcmp(type, "nhops") == 0)
				printf("%s nhops-malloc inuse %s memuse %s\n",
				    name, inuse, used);
		}
		(void)pclose(memory);
	}

	if ((s = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
		err(1, "socket");
	down = calloc(rounds, sizeof(*down));
	up = calloc(rounds, sizeof(*up));
	for (int r = 0; r < rounds; r++) {
		t0 = now_ns();
		set_up(s, iff, 0);
		t1 = now_ns();
		set_up(s, iff, 1);
		t2 = now_ns();
		down[r] = t1 - t0;
		up[r] = t2 - t1;
	}
	qsort(down, rounds, sizeof(*down), cmp_u64);
	qsort(up, rounds, sizeof(*up), cmp_u64);
	printf("%s groups %d down-median %ju down-min %ju up-median %ju "
	       "up-min %ju\n",
	    name, g, (uintmax_t)down[rounds / 2], (uintmax_t)down[0],
	    (uintmax_t)up[rounds / 2], (uintmax_t)up[0]);
}

int
main(int argc, char **argv)
{
	int off = 0;

	if (argc < 4)
		errx(1, "usage: see the comment at the top of the source");
	rs = socket(PF_ROUTE, SOCK_RAW, AF_INET);
	if (rs < 0)
		err(1, "socket(PF_ROUTE)");
	setsockopt(rs, SOL_SOCKET, SO_USELOOPBACK, &off, sizeof(off));
	shutdown(rs, SHUT_RD);

	if (strcmp(argv[1], "ecmp") == 0 && argc == 6) {
		char name[32];

		snprintf(name, sizeof(name), "ecmp-%s:%s", argv[4], argv[5]);
		bench_ecmp(name, atoi(argv[2]), atoi(argv[3]), atoi(argv[4]),
		    atoi(argv[5]));
	} else if (strcmp(argv[1], "mixed") == 0 && argc == 4) {
		bench_mixed("mixed", atoi(argv[2]), atoi(argv[3]));
	} else if (strcmp(argv[1], "wide") == 0 && argc == 5) {
		bench_wide(atoi(argv[4]) ? "wide-mixed" : "wide", atoi(argv[2]),
		    atoi(argv[3]), atoi(argv[4]));
	} else if (strcmp(argv[1], "event") == 0 && argc == 6) {
		char name[32];

		snprintf(name, sizeof(name), "event%s-%s",
		    atoi(argv[5]) ? "-mixed" : "", argv[3]);
		bench_event(name, argv[2], atoi(argv[3]), atoi(argv[4]),
		    atoi(argv[5]));
	} else
		errx(1, "bad arguments");
	return (0);
}
