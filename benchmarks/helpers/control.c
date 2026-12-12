#include <sys/param.h>
#include <sys/sysctl.h>

#include <arpa/inet.h>
#include <err.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "paths.h"

static route_op *send_op;
static bool dry, latency;
static int count, family, sequence;
static uint64_t *samples;
static union address gateways[65];

static uint64_t
now(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC_PRECISE, &ts) != 0)
		err(1, "clock_gettime");
	return ((uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec);
}

static union address
address(bool gateway, unsigned index)
{
	union address a = { 0 };
	if (family == AF_INET) {
		a.v4.sin_family = AF_INET;
		a.v4.sin_len = sizeof(a.v4);
		a.v4.sin_addr.s_addr = htonl(
		    (gateway ? 0xc0000202u : 0x0a000001u) + index);
	} else {
		a.v6.sin6_family = AF_INET6;
		a.v6.sin6_len = sizeof(a.v6);
		inet_pton(AF_INET6, gateway ? "2001:db8:1::" : "2001:db8:10::",
		    &a.v6.sin6_addr);
		uint32_t word = htonl(index + (gateway ? 2 : 1));
		memcpy(&a.v6.sin6_addr.s6_addr[12], &word, sizeof(word));
	}
	return (a);
}

bool
bench_index(const struct sockaddr *sa, unsigned count_, unsigned *index)
{
	if (sa->sa_family == AF_INET) {
		*index =
		    ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr) -
		    0x0a000001u;
	} else if (sa->sa_family == AF_INET6) {
		const struct in6_addr *a =
		    &((const struct sockaddr_in6 *)sa)->sin6_addr;
		union address first = address(false, 0);
		if (memcmp(a, &first.v6.sin6_addr, 12) != 0)
			return (false);
		uint32_t word;
		memcpy(&word, a->s6_addr + 12, 4);
		*index = ntohl(word) - 1;
	} else
		return (false);
	return (*index < count_);
}

static void
gate(const char *want)
{
	char line[24];
	if (!dry && (!fgets(line, sizeof(line), stdin) || strcmp(line, want)))
		errx(1, "controller disconnected");
}

static int
compare(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return ((x > y) - (x < y));
}

static void
phase(const char *name, enum operation op, int path, unsigned metric,
    unsigned weight)
{
	printf("READY %d %s %d %d\n", ++sequence, name, path, count);
	fflush(stdout);
	gate("go\n");
	uint64_t start = dry ? 0 : now();
	for (int i = 0; i < count; i++) {
		union address dst = address(false, i);
		if (!dry) {
			uint64_t one = latency ? now() : 0;
			send_op(op, &dst, path >= 0 ? &gateways[path] : NULL,
			    metric, weight);
			if (latency)
				samples[i] = now() - one;
		}
	}
	uint64_t elapsed = dry ? 0 : now() - start;
	printf("DONE %d %llu\n", sequence, (unsigned long long)elapsed);
	fflush(stdout);
	gate("next\n");
	if (!dry && latency) {
		qsort(samples, count, sizeof(*samples), compare);
		printf("PERCENTILES %d %llu %llu %llu\n", sequence,
		    (unsigned long long)samples[(count - 1) / 2],
		    (unsigned long long)samples[(95LL * count + 99) / 100 - 1],
		    (unsigned long long)samples[(99LL * count + 99) / 100 - 1]);
	}
}

static void
check(const union address *gw, const unsigned *metrics, const unsigned *weights,
    int members)
{
	if (dry)
		return;
	int probes[] = { 0, count / 2, count - 1 };
	for (unsigned i = 0; i < nitems(probes); i++) {
		union address dst = address(false, probes[i]);
		nl_check(&dst, gw, metrics, weights, members);
	}
}

int
main(int argc, char **argv)
{
	if (argc != 9)
		errx(1,
		    "api family count width metric tiers equal|weighted count|latency|dry");
	bool nl = strcmp(argv[1], "nl") == 0;
	if (!nl && strcmp(argv[1], "rs"))
		errx(1, "unknown API");
	int af = atoi(argv[2]), width = atoi(argv[4]), metric = atoi(argv[5]),
	    tiers = atoi(argv[6]);
	count = atoi(argv[3]);
	if ((af != 4 && af != 6) || count < 1 || count > 1000000 || width < 1 ||
	    width > 64 || tiers < 1 || tiers > 2 || tiers > width ||
	    metric < 0 || metric > 1000)
		errx(1, "invalid case");
	bool shared = strcmp(argv[7], "shared-gateway") == 0;
	if (shared && (width != 2 || tiers != 2))
		errx(1, "shared gateway requires two tiers");
	bool weighted = strcmp(argv[7], "weighted") == 0;
	if (!shared && !weighted && strcmp(argv[7], "equal"))
		errx(1, "invalid weight mode");
	dry = !strcmp(argv[8], "dry");
	latency = !strcmp(argv[8], "latency");
	if (!dry && !latency && strcmp(argv[8], "count"))
		errx(1, "invalid measure mode");
	family = af == 4 ? AF_INET : AF_INET6;
	if (!dry) {
		int jailed = 0;
		size_t len = sizeof(jailed);
		char host[MAXHOSTNAMELEN];
		if (sysctlbyname("security.jail.jailed", &jailed, &len, NULL,
			0) ||
		    !jailed || gethostname(host, sizeof(host)) ||
		    strcmp(host, "nhgrp-bench"))
			errx(1,
			    "route worker requires its disposable benchmark jail");
		nl_open_bench();
		if (!nl)
			rs_open_bench(family);
		send_op = nl ? nl_op_bench : rs_op_bench;
	}
	if (latency && (samples = calloc(count, sizeof(*samples))) == NULL)
		err(1, "allocate latency samples");
	printf("WORKER %d\n", getpid());
	for (int j = 0; j <= width; j++)
		gateways[j] = address(true, j);
	if (shared)
		gateways[1] = gateways[0];
	unsigned int metrics[64], weights[64];
	for (int j = 0; j < width; j++) {
		metrics[j] = tiers == 2 && j >= (width + 1) / 2 ? metric + 100 :
								  metric;
		weights[j] = weighted ? 1 + j % 8 : 1;
		phase(j == 0 ? "create" : "append", j == 0 ? ADD : APPEND, j,
		    metrics[j], weights[j]);
		check(gateways, metrics, weights, j + 1);
	}
	phase("get", GET, -1, 0, 0);
	printf("READY %d %s -1 1\n", ++sequence,
	    nl ? "nl-table-dump" : "pf-route-sysctl-dump");
	fflush(stdout);
	gate("go\n");
	uint64_t dump_start = dry ? 0 : now();
	if (!dry) {
		if (nl)
			nl_dump_bench(family, count, width);
		else
			rs_dump_bench(family, count, width);
	}
	printf("DONE %d %llu\n", sequence,
	    dry ? 0ULL : (unsigned long long)(now() - dump_start));
	fflush(stdout);
	gate("next\n");
	if (!nl) {
		phase("change-path-weight", UPDATE, 0, 0, weights[0] + 1);
		weights[0]++;
		check(gateways, metrics, weights, width);
	} else {
		/* FreeBSD Netlink REPLACE installs a complete new route. */
		phase("replace-with-single", UPDATE, width, metric, 2);
		unsigned replacement_weight = 2;
		check(&gateways[width], metrics, &replacement_weight, 1);
		phase("get-replacement", GET, -1, 0, 0);
		phase("replace-original", UPDATE, 0, metrics[0], weights[0]);
		for (int j = 1; j < width; j++)
			phase("append-after-replace", APPEND, j, metrics[j],
			    weights[j]);
	}
	check(gateways, metrics, weights, width);
	if (shared && !nl) {
		/* RTM_DELETE by gateway selects the first matching path. */
		phase("delete-best-by-gateway", DEL, 0, 0, 0);
		check(gateways + 1, metrics + 1, weights + 1, 1);
		phase("delete-last", DEL, 1, 0, 0);
		check(gateways, metrics, weights, 0);
	} else
		for (int j = width - 1; j >= 0; j--) {
			phase(j == 0 ? "delete-last" :
				       (j == 1 ? "collapse" : "delete-member"),
			    DEL, j, nl ? metrics[j] : 0, 0);
			check(gateways, metrics, weights, j);
		}
	puts("COMPLETE");
	free(samples);
	return (0);
}
