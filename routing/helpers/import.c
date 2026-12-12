#include <sys/socket.h>

#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>

#include <err.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int s, seq;

static void
parse(const char *str, struct sockaddr_storage *ss)
{
	struct addrinfo hints = { .ai_flags = AI_NUMERICHOST }, *res;

	if (getaddrinfo(str, NULL, &hints, &res) != 0)
		errx(1, "bad address %s", str);
	memcpy(ss, res->ai_addr, res->ai_addrlen); /* scope id handled */
	freeaddrinfo(res);
}

static void
mask(int af, int plen, struct sockaddr_storage *ss)
{
	memset(ss, 0, sizeof(*ss));
	if (af == AF_INET) {
		struct sockaddr_in *m = (void *)ss;
		m->sin_family = AF_INET;
		m->sin_len = sizeof(*m);
		m->sin_addr.s_addr = htonl(
		    plen ? 0xffffffffu << (32 - plen) : 0);
	} else {
		struct sockaddr_in6 *m = (void *)ss;
		m->sin6_family = AF_INET6;
		m->sin6_len = sizeof(*m);
		for (int i = 0; i < plen; i++)
			m->sin6_addr.s6_addr[i / 8] |= 0x80 >> (i % 8);
	}
}

static int
add(struct sockaddr_storage *dst, struct sockaddr_storage *gw,
    struct sockaddr_storage *nm, int flags)
{
	char buf[512] = { 0 };
	struct rt_msghdr *rtm = (void *)buf;
	char *cp = buf + sizeof(*rtm);
	struct sockaddr *sa[] = { (void *)dst, (void *)gw, (void *)nm };

	memset(rtm, 0, sizeof(*rtm));
	rtm->rtm_version = RTM_VERSION;
	rtm->rtm_type = RTM_ADD;
	rtm->rtm_flags = RTF_UP | RTF_GATEWAY | RTF_STATIC | flags;
	rtm->rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
	rtm->rtm_seq = ++seq;
	rtm->rtm_pid = getpid();
	for (int i = 0; i < 3; i++) {
		memcpy(cp, sa[i], sa[i]->sa_len);
		cp += SA_SIZE(sa[i]);
	}
	rtm->rtm_msglen = cp - buf;
	return (write(s, buf, rtm->rtm_msglen) < 0 ? -1 : 0);
}

int
main(int argc, char **argv)
{
	int blackhole = (argc > 1 && strcmp(argv[1], "-b") == 0);
	int off = 0, ok = 0, bad = 0, plen, af;
	char afs[16], dsts[80], gws[80], *slash;
	struct sockaddr_storage dst, gw, nm;

	if ((s = socket(PF_ROUTE, SOCK_RAW, 0)) < 0)
		err(1, "socket");
	/* don't echo our own messages back: write() still returns errors */
	if (setsockopt(s, SOL_SOCKET, SO_USELOOPBACK, &off, sizeof(off)) != 0)
		err(1, "SO_USELOOPBACK");

	int fields;

	while ((fields = scanf("%15s %79s %79s", afs, dsts, gws)) == 3) {
		if (strcmp(afs, "inet") != 0 && strcmp(afs, "inet6") != 0)
			errx(1, "unknown family: %s", afs);
		af = strcmp(afs, "inet6") == 0 ? AF_INET6 : AF_INET;
		if (strcmp(dsts, "default") == 0)
			strcpy(dsts, af == AF_INET ? "0.0.0.0/0" : "::/0");
		if ((slash = strchr(dsts, '/')) != NULL) {
			*slash = '\0';
			char *end;
			long length = strtol(slash + 1, &end, 10);
			if (end == slash + 1 || *end != '\0' || length < 0 ||
			    length > (af == AF_INET ? 32 : 128))
				errx(1, "bad prefix length: %s", slash + 1);
			plen = length;
		} else
			plen = (af == AF_INET) ? 32 : 128;

		parse(dsts, &dst);
		if (dst.ss_family != af)
			errx(1, "address family mismatch: %s", dsts);
		mask(af, plen, &nm);
		if (blackhole)
			parse(af == AF_INET ? "127.0.0.1" : "::1", &gw);
		else
			parse(gws, &gw);

		if (add(&dst, &gw, &nm, blackhole ? RTF_BLACKHOLE : 0) == 0)
			ok++;
		else {
			bad++;
			if (bad < 10)
				warn("%s/%d", dsts, plen);
		}
	}
	if (fields != EOF || ferror(stdin))
		errx(1, "incomplete input");
	printf("added %d, failed %d\n", ok, bad);
	return (bad != 0);
}
