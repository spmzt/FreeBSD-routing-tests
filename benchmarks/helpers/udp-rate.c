#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <netinet/in.h>

#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint64_t
ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC_PRECISE, &ts))
		err(1, "clock");
	return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
static int
cmp(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return (x > y) - (x < y);
}
static void
endpoint(struct sockaddr_storage *ss, int af, int port, const char *ip)
{
	memset(ss, 0, sizeof(*ss));
	ss->ss_family = af;
	if (af == AF_INET) {
		struct sockaddr_in *a = (void *)ss;
		a->sin_len = sizeof(*a);
		a->sin_port = htons(port);
		if (ip && inet_pton(af, ip, &a->sin_addr) != 1)
			errx(1, "bad IPv4");
	} else {
		struct sockaddr_in6 *a = (void *)ss;
		a->sin6_len = sizeof(*a);
		a->sin6_port = htons(port);
		if (ip && inet_pton(af, ip, &a->sin6_addr) != 1)
			errx(1, "bad IPv6");
	}
}
static void
sender(int af, const char *ip, int n, int flows, int size, int pps)
{
	int *fds = calloc(flows, sizeof(*fds)), ttl = 64;
	if (!fds)
		err(1, "allocate sockets");
	struct sockaddr_storage peer, local;
	endpoint(&peer, af, 27616, ip);
	for (int i = 0; i < flows; i++) {
		endpoint(&local, af, 30000 + i, NULL);
		int fd = socket(af, SOCK_DGRAM, 0);
		if (fd < 0 || bind(fd, (void *)&local, local.ss_len) ||
		    setsockopt(fd, af == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
			af == AF_INET ? IP_TTL : IPV6_UNICAST_HOPS, &ttl,
			sizeof(ttl)) ||
		    connect(fd, (void *)&peer, peer.ss_len))
			err(1, "prepare UDP flow");
		fds[i] = fd;
	}
	char payload[1452] = { 0 }, go[8];
	puts("READY");
	fflush(stdout);
	if (!fgets(go, sizeof(go), stdin) || strcmp(go, "go\n"))
		errx(1, "gate");
	uint64_t start = ns();
	for (int i = 0; i < n; i++) {
		if (pps && i && !(i % 32)) {
			uint64_t due = start + (uint64_t)i * 1000000000 / pps;
			struct timespec t = { due / 1000000000,
				due % 1000000000 };
			int e;
			do {
				e = clock_nanosleep(CLOCK_MONOTONIC,
				    TIMER_ABSTIME, &t, NULL);
			} while (e == EINTR);
			if (e)
				errc(1, e, "pace sender");
		}
		uint64_t stamp = ns();
		uint32_t seq = i;
		memcpy(payload, &seq, sizeof(seq));
		memcpy(payload + 8, &stamp, sizeof(stamp));
		if (send(fds[i % flows], payload, size, 0) != size)
			err(1, "send packet %d", i);
	}
	printf("{\"sent\":%d,\"send_ns\":%llu}\n", n,
	    (unsigned long long)(ns() - start));
}
static void
receiver(int af, const char *ip, int n, int size)
{
	struct sockaddr_storage addr;
	endpoint(&addr, af, 27616, ip);
	int fd = socket(af, SOCK_DGRAM, 0), one = 1;
	int receive_buffer = 2 * 1024 * 1024;
	struct timeval timeout = { .tv_sec = 3 };
	if (fd < 0 || bind(fd, (void *)&addr, addr.ss_len) ||
	    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer,
		sizeof(receive_buffer)) ||
	    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
		sizeof(timeout)) ||
	    setsockopt(fd, af == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
		af == AF_INET ? IP_RECVTTL : IPV6_RECVHOPLIMIT, &one,
		sizeof(one)))
		err(1, "prepare UDP sink");
	uint8_t *seen = calloc(n, 1);
	uint64_t *times = calloc(n, sizeof(*times)), first = 0, last = 0;
	if (!times || !seen)
		err(1, "allocate receiver histogram");
	puts("READY");
	fflush(stdout);
	int got = 0, dup = 0;
	bool stopped = false;
	while (got < n) {
		struct pollfd fds[] = { { fd, POLLIN, 0 },
			{ stopped ? -1 : STDIN_FILENO, POLLIN, 0 } };
		int rc;
		do {
			rc = poll(fds, 2, stopped ? 20 : 3000);
		} while (rc < 0 && errno == EINTR);
		if (rc < 0)
			err(1, "poll UDP");
		if (rc == 0)
			break;
		if (fds[1].revents & (POLLIN | POLLHUP))
			stopped = true;
		if (!(fds[0].revents & POLLIN))
			continue;
		char buf[1452];
		union {
			struct cmsghdr align;
			char bytes[128];
		} aux;
		struct iovec io = { buf, sizeof(buf) };
		struct msghdr msg = { .msg_iov = &io,
			.msg_iovlen = 1,
			.msg_control = &aux,
			.msg_controllen = sizeof(aux) };
		ssize_t len = recvmsg(fd, &msg, 0);
		if (len < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			break;
		if (len != size || (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)))
			errx(1, "invalid datagram");
		uint64_t now = ns(), stamp;
		uint32_t seq;
		int hops = -1;
		for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c;
		    c = CMSG_NXTHDR(&msg, c)) {
			if (c->cmsg_level == IPPROTO_IP &&
			    c->cmsg_type == IP_RECVTTL)
				hops = *(unsigned char *)CMSG_DATA(c);
			if (c->cmsg_level == IPPROTO_IPV6 &&
			    c->cmsg_type == IPV6_HOPLIMIT)
				memcpy(&hops, CMSG_DATA(c), sizeof(hops));
		}
		if (hops != 63)
			errx(1,
			    "received hop limit %d, expected one routing hop",
			    hops);
		memcpy(&seq, buf, sizeof(seq));
		memcpy(&stamp, buf + 8, sizeof(stamp));
		if (seq >= (unsigned)n || stamp > now)
			errx(1, "invalid sequence/timestamp");
		if (seen[seq]++) {
			dup++;
			continue;
		}
		if (got == 0)
			first = now;
		last = now;
		times[got++] = now - stamp;
	}
	if (!got)
		errx(1, "no transit packets received");
	qsort(times, got, sizeof(*times), cmp);
	printf("{\"received\":%d,\"duplicates\":%d,\"receive_span_ns\":%llu,"
	       "\"p50_ns\":%llu,\"p95_ns\":%llu,\"p99_ns\":%llu}\n",
	    got, dup, (unsigned long long)(last - first),
	    (unsigned long long)times[(got - 1) / 2],
	    (unsigned long long)times[(95LL * got + 99) / 100 - 1],
	    (unsigned long long)times[(99LL * got + 99) / 100 - 1]);
}
int
main(int argc, char **argv)
{
	if (argc != 8)
		errx(1, "tx|rx af ip count flows payload_bytes offered_pps");
	int af = atoi(argv[2]), n = atoi(argv[4]), flows = atoi(argv[5]),
	    size = atoi(argv[6]), pps = atoi(argv[7]);
	if ((af != 4 && af != 6) || n < 1 || n > 10000000 || flows < 1 ||
	    flows > 4096 || size < 16 || size > 1452 || pps < 0)
		errx(1, "invalid UDP workload");
	af = af == 4 ? AF_INET : AF_INET6;
	if (!strcmp(argv[1], "rx"))
		receiver(af, argv[3], n, size);
	else if (!strcmp(argv[1], "tx"))
		sender(af, argv[3], n, flows, size, pps);
	else
		errx(1, "unknown endpoint role");
	return 0;
}
