/* Prints one line per RTM_ADD/RTM_DELETE/RTM_CHANGE seen on a routing socket.
 */
#include <sys/param.h>
#include <sys/socket.h>

#include <net/route.h>
#include <netinet/in.h>

#include <arpa/inet.h>
#include <err.h>
#include <stdio.h>
#include <unistd.h>

int
main(void)
{
	char buf[2048], abuf[INET_ADDRSTRLEN];
	struct rt_msghdr *rtm = (struct rt_msghdr *)buf;
	int s = socket(PF_ROUTE, SOCK_RAW, AF_INET);

	if (s < 0)
		err(1, "socket");
	setvbuf(stdout, NULL, _IOLBF, 0);
	puts("ready");
	for (;;) {
		ssize_t n = read(s, buf, sizeof(buf));
		if (n < 0)
			err(1, "read");
		if (n < (ssize_t)sizeof(*rtm) || rtm->rtm_version != RTM_VERSION ||
		    rtm->rtm_msglen > n)
			continue;
		const char *t = rtm->rtm_type == RTM_ADD ? "RTM_ADD" :
		    rtm->rtm_type == RTM_DELETE		 ? "RTM_DELETE" :
		    rtm->rtm_type == RTM_CHANGE		 ? "RTM_CHANGE" :
							   NULL;
		if (t == NULL)
			continue;
		struct sockaddr *sa = (struct sockaddr *)(rtm + 1);
		const char *gw = "-";
		for (int i = 0; i < RTAX_MAX; i++) {
			if ((rtm->rtm_addrs & (1 << i)) == 0)
				continue;
			if ((char *)sa + 2 > buf + rtm->rtm_msglen ||
			    (char *)sa + SA_SIZE(sa) > buf + rtm->rtm_msglen)
				errx(1, "truncated routing message");
			if (i == RTAX_GATEWAY && sa->sa_family == AF_INET &&
			    sa->sa_len >= sizeof(struct sockaddr_in))
				gw = inet_ntop(AF_INET,
				    &((struct sockaddr_in *)sa)->sin_addr, abuf,
				    sizeof(abuf));
			sa = (struct sockaddr *)((char *)sa + SA_SIZE(sa));
		}
		printf("%s gw %s\n", t, gw);
	}
}
