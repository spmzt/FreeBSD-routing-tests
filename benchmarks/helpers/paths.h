#include <sys/types.h>
#include <sys/socket.h>

#include <netinet/in.h>

#include <stdbool.h>
#include <stdint.h>

union address {
	struct sockaddr sa;
	struct sockaddr_in v4;
	struct sockaddr_in6 v6;
};
enum operation { ADD, APPEND, GET, UPDATE, DEL };
typedef void route_op(enum operation, const union address *,
    const union address *, unsigned int, unsigned int);
void nl_open_bench(void);
void rs_open_bench(int);
route_op nl_op_bench, rs_op_bench;
void nl_check(const union address *, const union address *, const unsigned *,
    const unsigned *, unsigned);
void rs_dump_bench(int, unsigned int, unsigned int);
void nl_dump_bench(int, unsigned int, unsigned int);
bool bench_index(const struct sockaddr *, unsigned int, unsigned int *);
void nl_lookup(const union address *, unsigned, bool, const union address *,
    unsigned, const union address *);
