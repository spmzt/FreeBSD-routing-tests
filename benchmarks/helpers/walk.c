#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>

#include <net/if.h>
#include <netinet/in.h>

#include <arpa/inet.h>
#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "paths.h"

static uint64_t
stamp(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC_PRECISE, &ts) != 0)
		err(1, "clock_gettime");
	return ((uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec);
}

static union address
ipv4(uint32_t host)
{
	union address addr = { 0 };
	addr.v4.sin_len = sizeof(addr.v4);
	addr.v4.sin_family = AF_INET;
	addr.v4.sin_addr.s_addr = htonl(host);
	return (addr);
}

static unsigned
weight(int i, int member, bool varied)
{
	return (varied ? 1 + ((i >> (3 * (member % 4))) & 7) : 1);
}

int
main(int argc, char **argv)
{
	char hostname[MAXHOSTNAMELEN], gate[12];
	int jailed = 0;
	size_t len = sizeof(jailed);
	if (argc != 7 ||
	    sysctlbyname("security.jail.jailed", &jailed, &len, NULL, 0) ||
	    !jailed || gethostname(hostname, sizeof(hostname)) ||
	    strcmp(hostname, "nhgrp-bench"))
		errx(1,
		    "expected private benchmark VNET, interface, prefix count, width, tiers, layout and action");
	int n = atoi(argv[2]), width = atoi(argv[3]), tiers = atoi(argv[4]);
	bool varied = strcmp(argv[5], "varied") == 0,
	     deladdr = strcmp(argv[6], "delete-address") == 0;
	if (n < 1 || n > 1000000 || width < 1 || width > 64 || tiers < 1 ||
	    tiers > 2 || (varied && width != 4) ||
	    (!varied && strcmp(argv[5], "constant")) ||
	    (!deladdr && strcmp(argv[6], "down")) ||
	    strncmp(argv[1], "epair", 5))
		errx(1, "invalid walk case");
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq req = { 0 };
	strlcpy(req.ifr_name, argv[1], sizeof(req.ifr_name));
	if (fd == -1 || ioctl(fd, SIOCGIFFLAGS, &req) ||
	    !(req.ifr_flags & IFF_UP))
		err(1, "verify up benchmark interface");
	req.ifr_flags &= ~IFF_UP;
	if (deladdr) {
		union address own = ipv4(0xc0000201);
		memcpy(&req.ifr_addr, &own.v4, sizeof(own.v4));
	}
	nl_open_bench();
	rs_open_bench(AF_INET);
	union address gateways[64];
	unsigned metrics[64], weights[64];
	for (int j = 0; j < width; j++) {
		gateways[j] = ipv4(0xc0000202 + j);
		metrics[j] = tiers == 2 && j >= (width + 1) / 2 ? 20 : 1;
		for (int i = 0; i < n; i++) {
			union address dst = ipv4(0x0a000001 + i);
			rs_op_bench(j == 0 ? ADD : APPEND, &dst, &gateways[j],
			    metrics[j], weight(i, j, varied));
		}
	}
	for (int k = 0; k < 3; k++) {
		int i = (n - 1) * k / 2;
		union address dst = ipv4(0x0a000001 + i);
		for (int j = 0; j < width; j++)
			weights[j] = weight(i, j, varied);
		nl_check(&dst, gateways, metrics, weights, width);
	}
	printf("READY %d\n", getpid());
	fflush(stdout);
	if (!fgets(gate, sizeof(gate), stdin) || strcmp(gate, "go\n"))
		errx(1, "walk gate");
	uint64_t begin = stamp();
	if (ioctl(fd, deladdr ? SIOCDIFADDR : SIOCSIFFLAGS, &req))
		err(1, "interface operation");
	printf("DONE %ju\n", (uintmax_t)(stamp() - begin));
	fflush(stdout);
	if (!fgets(gate, sizeof(gate), stdin) || strcmp(gate, "next\n"))
		errx(1, "verification gate");
	rs_dump_bench(AF_INET, n, deladdr ? 0 : width);
	return (0);
}
