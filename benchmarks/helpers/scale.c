#include <sys/param.h>
#include <sys/sysctl.h>

#include <arpa/inet.h>
#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "paths.h"

static unsigned total, width, hostlen;
#define STRIDE 104729U
#define CHUNK  31250U

static int family, sequence;
static bool netlink;
static union address prefix, gateway, alternate;
static route_op *send_op;

static uint64_t
now(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC_PRECISE, &ts) != 0)
		err(1, "clock_gettime");
	return ((uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec);
}

static union address
addr(unsigned index)
{
	union address dst = prefix;
	uint32_t key = (uint64_t)index * STRIDE % total + 1;
	if (family == AF_INET) {
		dst.v4.sin_addr.s_addr = htonl(0x0a000000 + key);
	} else {
		key = htonl(key);
		memcpy(&dst.v6.sin6_addr.s6_addr[12], &key, sizeof(key));
	}
	return (dst);
}

bool
bench_index(const struct sockaddr *sa, unsigned unused, unsigned *index)
{
	uint32_t key;
	(void)unused;
	if (sa->sa_family != family)
		return (false);
	if (family == AF_INET) {
		const struct sockaddr_in *sin = (const void *)sa;
		key = ntohl(sin->sin_addr.s_addr) - 0x0a000000;
	} else {
		const struct sockaddr_in6 *s6 = (const void *)sa;
		if (memcmp(&s6->sin6_addr, &prefix.v6.sin6_addr, 12) != 0)
			return (false);
		memcpy(&key, &s6->sin6_addr.s6_addr[12], sizeof(key));
		key = ntohl(key);
	}
	*index = key - 1;
	return (*index < total);
}

static void
gate(const char *want)
{
	char line[24];
	if (fgets(line, sizeof(line), stdin) == NULL || strcmp(line, want) != 0)
		errx(1, "controller disconnected");
}

static void
phase(const char *name, enum operation op, unsigned start, unsigned n,
    unsigned weight)
{
	uint64_t begin, elapsed;
	unsigned metric = !netlink && op == DEL ? 0 : 1;
	printf("READY %d %s %u %u\n", ++sequence, name, start, n);
	fflush(stdout);
	gate("go\n");
	begin = now();
	for (unsigned i = 0; i < n; i++) {
		union address dst = addr(start + i);
		send_op(op, &dst,
		    op == APPEND || strcmp(name, "remove-second") == 0 ?
			&alternate :
			&gateway,
		    metric, weight);
	}
	elapsed = now() - begin;
	printf("DONE %d %ju\n", sequence, (uintmax_t)elapsed);
	fflush(stdout);
	gate("next\n");
}

static void
check(unsigned start, unsigned n, unsigned members)
{
	const unsigned probes[] = { 0, n / 2, n - 1 };
	const unsigned metrics[] = { 1, 1 }, weights[] = { 1, 2 };
	const union address gates[] = { gateway, alternate };
	for (unsigned i = 0; i < nitems(probes); i++) {
		union address dst = addr(start + probes[i]);
		nl_check(&dst, gates, metrics, weights, members);
	}
}

static union address
parse_addr(const char *v4, const char *v6)
{
	union address out = prefix;
	if (family == AF_INET)
		inet_pton(family, v4, &out.v4.sin_addr);
	else
		inet_pton(family, v6, &out.v6.sin6_addr);
	return (out);
}

static void
probe(void)
{
	union address parent = parse_addr("198.18.0.0", "2001:db8:abcd::");
	union address child = parse_addr("198.18.1.0", "2001:db8:abcd:1::");
	union address dst = parse_addr("198.18.1.23", "2001:db8:abcd:1::17");
	unsigned p = family == AF_INET ? 16 : 48;
	unsigned c = family == AF_INET ? 24 : 64;
	nl_lookup(&parent, p, true, &parent, p, &gateway);
	nl_lookup(&child, c, true, &child, c, &alternate);
	nl_lookup(&dst, hostlen, true, NULL, 0, NULL);
	nl_lookup(&dst, hostlen, false, &child, c, &alternate);
}

static void
queries(const char *name, unsigned start, unsigned n, bool exact, bool miss)
{
	uint64_t begin, elapsed;
	printf("READY %d %s %u %u\n", ++sequence, name, start, n);
	fflush(stdout);
	gate("go\n");
	begin = now();
	for (unsigned i = 0; i < n; i++) {
		union address dst = addr(start + i);
		if (miss) {
			if (family == AF_INET)
				dst.v4.sin_addr.s_addr ^= htonl(0x00400000);
			else
				dst.v6.sin6_addr.s6_addr[5] ^= 0x40;
		}
		if (netlink)
			nl_lookup(&dst, hostlen, exact, miss ? NULL : &dst,
			    hostlen, NULL);
		else
			rs_op_bench(GET, &dst, NULL, 0, 0);
	}
	elapsed = now() - begin;
	printf("DONE %d %ju\n", sequence, (uintmax_t)elapsed);
	fflush(stdout);
	gate("next\n");
}

int
main(int argc, char **argv)
{
	char host[MAXHOSTNAMELEN];
	int jailed = 0;
	size_t len = sizeof(jailed);
	if (argc != 10 ||
	    sysctlbyname("security.jail.jailed", &jailed, &len, NULL, 0) != 0 ||
	    !jailed || gethostname(host, sizeof(host)) != 0 ||
	    strcmp(host, "nhgrp-bench") != 0)
		errx(1, "requires private benchmark VNET and controller");
	netlink = strcmp(argv[1], "nl") == 0;
	if (!netlink && strcmp(argv[1], "rs") != 0)
		errx(1, "bad API");
	int af = atoi(argv[2]);
	if (af != 4 && af != 6)
		errx(1, "bad address family");
	family = af == 4 ? AF_INET : AF_INET6;
	prefix.sa.sa_family = gateway.sa.sa_family = family;
	if (af == 4) {
		prefix.v4.sin_len = gateway.v4.sin_len = sizeof(
		    struct sockaddr_in);
		inet_pton(AF_INET, "192.0.2.2", &gateway.v4.sin_addr);
	} else {
		prefix.v6.sin6_len = gateway.v6.sin6_len = sizeof(
		    struct sockaddr_in6);
		inet_pton(AF_INET6, "2001:db8:10::", &prefix.v6.sin6_addr);
		inet_pton(AF_INET6, "2001:db8:1::2", &gateway.v6.sin6_addr);
	}
	width = (unsigned)atoi(argv[4]);
	total = (unsigned)atoi(argv[9]);
	if ((total != 512 && total != 1000000) || (width != 1 && width != 2) ||
	    (width == 2 && total != 512))
		errx(1, "invalid table layout");
	hostlen = af == 4 ? 32 : 128;
	alternate = parse_addr("192.0.2.3", "2001:db8:1::3");
	nl_open_bench();
	if (!netlink)
		rs_open_bench(family);
	send_op = netlink ? nl_op_bench : rs_op_bench;
	printf("WORKER %d\n", getpid());
	fflush(stdout);
	if (strcmp(argv[7], "probe") == 0) {
		probe();
	} else if (strcmp(argv[7], "import") == 0 ||
	    strcmp(argv[7], "withdraw") == 0) {
		bool fill = strcmp(argv[7], "import") == 0;
		unsigned chunk = total == 512 ? 512 : CHUNK;
		if (!fill) {
			nl_dump_bench(family, total, width);
			if (width == 2)
				phase("remove-second", DEL, 0, total, 0);
		}
		for (unsigned i = 0; i < total; i += chunk)
			phase(fill ? "full-import" : "full-withdraw",
			    fill ? ADD : DEL, i, chunk, fill ? 1 : 0);
		if (fill && width == 2)
			phase("add-second", APPEND, 0, total, 2);
		nl_dump_bench(family, fill ? total : 0, width);
		check(0, total, fill ? width : 0);
	} else {
		unsigned n = (unsigned)atoi(argv[3]), trial;
		if (n != (total == 512 ? 512U : 4096U) ||
		    sscanf(argv[7], "trial-%u", &trial) != 1 || trial > 30)
			errx(1, "invalid batch");
		unsigned start = (trial * 2 + (netlink ? 0U : 1U)) * n;
		unsigned second = start + total / 2;
		if (netlink) {
			if (trial % 2 == 0) {
				queries("exact-hit", start, n, true, false);
				queries("lpm-hit", second, n, false, false);
				queries("exact-miss", start, n, true, true);
				queries("lpm-miss", second, n, false, true);
			} else {
				queries("lpm-hit", start, n, false, false);
				queries("exact-hit", second, n, true, false);
				queries("lpm-miss", start, n, false, true);
				queries("exact-miss", second, n, true, true);
			}
		} else
			queries("lpm-hit", start, n, false, false);
		if (width == 1) {
			unsigned off = start + total / 3;
			phase("delete-last", DEL, off, n, 0);
			check(off, n, 0);
			phase("create", ADD, off, n, 1);
			check(off, n, 1);
		}
	}
	puts("COMPLETE");
	return (0);
}
