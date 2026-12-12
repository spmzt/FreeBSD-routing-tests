# FreeBSD routing tests

Run Kyua from this checkout on the FreeBSD system you want to test. The
routing, protocol and forwarding cases create their own VNETs. They compile
their C helpers in Kyua's working directory using the running system's headers.

```sh
kyua list
kyua test routing
kyua test protocols/peering:bird_ecmp protocols/peering:frr_ecmp
kyua test benchmarks/control_plane:nl6_control benchmarks/forwarding:udp6_paced_ecmp
kyua report --verbose --results-filter=passed,failed,broken,skipped,xfail
```

Run network cases as root. Use a kernel with VIMAGE and multipath routing, a
Kyua with jail execution support, and the FreeBSD test distribution including
`/usr/tests/sys/common/vnet.subr`. The suite uses the base compiler and ATF
headers. Install Python 3 and jq for the cases that use them. The available
FIB algorithm and tunnel modules determine which cases can run. Kyua reports
individual skips for optional protocol packages and datasets. Keep one Kyua
invocation active at a time when running protocol labs or benchmarks.

## Where the tests run

Kyua creates a temporary VNET jail for each case under `routing`,
`protocols/peering`, `benchmarks/control_plane` and `benchmarks/forwarding`.
The BIRD and FRR labs create their routers and feeds as child VNET jails.
Their interfaces, routes and forwarding settings belong to those VNETs.
Jails share the running FreeBSD kernel and host memory. Use a VM for
kernel regression tests or a full RIB replay when the host must stay up.

`protocols/mrt_format` and `benchmarks/native:compare` process files and
can run unprivileged. The other `benchmarks/native` cases run only when
explicitly configured on bare metal. They use host-wide power settings,
CPU affinity and hardware counters as described under Native measurements.

## Protocol lab

```text
feed 1 --- edge1 --- transit1 --- core --- transit2 --- edge2 --- feed 2
```

BIRD and FRR use the same five-router graph, addresses, expected kernel route
widths and packet checks. Each router runs eBGP, OSPFv2, OSPFv3 and BFD.
The edge routers originate separate BGP and OSPF test addresses. Kyua checks
adjacencies, queries each exact IPv4 and IPv6 prefix with `route -n -o get`
to check every egress interface, and verifies actual delivery from the core router.
It drops the remote end of one uplink, checks the surviving path, then brings
the link back. The FIB 1 cases also check for route leakage into FIB 0.

The nine suffixes for both `bird_` and `frr_` are `single`, `ecmp`,
`single_mrt`, `ecmp_mrt`, `single_sample_mrt`, `ecmp_sample_mrt`,
`single_full_mrt`, `ecmp_full_mrt` and `fib1`.
MRT cases add two independent GoBGP instances. Each peers with its local edge
on port 8055 and owns a reachable sink address. The test checks both families
after injection, during uplink failure, and after withdrawing each feed.
The small synthetic TABLE_DUMP_V2 fixture is generated locally. Full cases use
an uncompressed, regular TABLE_DUMP_V2 file containing IPv4 and IPv6 unicast
RIBs. They inventory distinct prefixes, append two known destinations to a
private copy, compare each edge daemon's accepted route count against that
inventory, and follow a repeatable sample into the core router's FIB and through
withdrawal. Input prefixes must be eligible for the lab's BGP policy, including
AS-loop checks. The ECMP case expects two equal-cost paths to each sampled
prefix. If a sample has only one nexthop, compare the AS paths and other BGP
attributes received at the core before interpreting the kernel result.
Sample cases keep the first 10,000 distinct destinations
per family and all their entries from the original file. Set `rib_prefixes` to
change that limit. Both modes leave the supplied dump intact.

```sh
kyua test protocols/peering:bird_single_mrt protocols/peering:frr_single_mrt
kyua -v test_suites.routing.rib_dump=/path/to/rib.mrt test protocols/mrt_format:configured

kyua -v test_suites.routing.rib_dump=/path/to/rib.mrt test \
    protocols/peering:bird_ecmp_sample_mrt protocols/peering:frr_ecmp_sample_mrt

kyua -v test_suites.routing.rib_dump=/path/to/rib.mrt test \
    protocols/peering:bird_ecmp_full_mrt
kyua -v test_suites.routing.rib_dump=/path/to/rib.mrt test \
    protocols/peering:frr_ecmp_full_mrt
```

BIRD needs `bird` and `birdc`. FRR needs `vtysh`, `zebra`, `bgpd`, `ospfd`,
`ospf6d`, and `bfdd`. Setup uses private configuration files, control sockets
and PIDs. Override `frr_dir`, `gobgp` or `gobgpd` through the same
`test_suites.routing` namespace if the package layout differs. Each GoBGP feed advertises itself
as the next hop on its adjacent edge session.

For dumps that contain unrecognized extended communities, use a GoBGP
release that preserves those attributes, such as 4.11.0. A parse error
fails the test even if the importer continues with later records.
To select a separate installation, pass the two executable paths.

```sh
kyua -v test_suites.routing.gobgp=/path/to/gobgp \
    -v test_suites.routing.gobgpd=/path/to/gobgpd \
    -v test_suites.routing.rib_dump=/path/to/rib.mrt \
    test protocols/peering:frr_single_full_mrt
```

Full replay holds routing tables in both feeds, five routers and the
kernel FIBs. Use the sample cases to estimate memory requirements for
a particular dump before running a full replay.

## Routing and benchmark coverage

| Kyua program | Workloads |
|---|---|
| `routing/nhgrp` | Weighted slot allocation, GCD normalization, the slot cap, metric tiers, withdrawal and interface events |
| `routing/kernel_routes` | Route metrics and preferred-source selection, GIF nexthop state, and per-FIB interface events |
| `routing/rtnl_route` | Native Netlink group creation and merge, weights, expiration, and prefix origin |
| `routing/socket_io` | PF_ROUTE prefix import via gateway or blackhole and notification monitoring |
| `routing/fib_lookup`, `routing/mixed_gateways` | Static and nonstatic LPM, repeated gateway reuse, multipath, mixed IPv4/IPv6 gateways and egress changes |
| `routing/overlay`, `routing/forward_changes` | Geneve L2 and L3 with both inner and outer families, FIB isolation, bridge receive FIB, forwarded traffic across gateway, redirect, reject, blackhole, withdrawal and path MTU changes |
| `benchmarks/control_plane` | Acknowledged writes, exact GET and LPM, route dumps, metrics, whole groups, listeners, filtered walks, import and withdrawal |
| `benchmarks/forwarding` | IPv4 and IPv6 UDP transit with one path, ECMP, backup tiers, fixed or unpaced load, and cold or primed failover during a stream |
| `benchmarks/native` | Opt-in native process or CPU hardware counters, latency, route-table walks, UDP forwarding, and before/after ministat reports |

Forwarding transition cases use ordinary route operations and probes. Geneve
inheritance cases verify the configured mode and end-to-end delivery.

The control-plane defaults are 128 routes and one round. The scale smoke test
uses 512 prefixes. Explicitly enable million-prefix cases on a machine with
enough memory. The UDP defaults are 4,096 packets, 64 flows, 64-byte payloads
and 4,096 packets per second. Read stdout in a verbose Kyua report for timings,
packet counts, egress distribution and percentiles.

```sh
kyua -v test_suites.routing.routes=512 -v test_suites.routing.rounds=3 \
    test benchmarks/control_plane:rs4_control
kyua -v test_suites.routing.large=yes test benchmarks/control_plane:nl6_million
kyua -v test_suites.routing.flows=256 -v test_suites.routing.pps=20000 \
    test benchmarks/forwarding:udp4_primed_two_tiers
```

## Native measurements

The native counter cases require Intel HWP and performance cores. Select
worker CPUs available on the test host and the expected kernel revision.
The default kernel configuration is `GENERIC-NODEBUG`. Set `native_kernconf`
to benchmark another configuration. On AC
power, the controller saves powerd state and EPP, stops a running powerd,
sets all EPP controls to zero, verifies the policy between rounds, and restores
the previous values. It pins workers for the measurement and preserves raw
samples, a kernel/boot manifest and power snapshots in a fresh subdirectory of
`native_output`. An interrupted run without a COMPLETE marker is excluded from
comparison. The first trial is warmup. Set `KERNEL_REVISION` and
`WORKER_CPU` to the running kernel's Git revision and the worker CPU
you want to measure.

```sh
mkdir -p /var/tmp/routing-before
kyua -v test_suites.routing.native_output=/var/tmp/routing-before \
    -v test_suites.routing.native_revision="$KERNEL_REVISION" \
    -v test_suites.routing.native_side=before -v test_suites.routing.core="$WORKER_CPU" \
    -v test_suites.routing.events=core -v test_suites.routing.width=4 \
    test benchmarks/native:rs4_control
```

Use `native_side=after` with the candidate's revision and a separate output
directory on the candidate boot. `events` accepts `core`, `loads`, `branch`
or `latency`. Event availability depends on the CPU. Control cases accept
`routes`, `rounds`, `width`, `tiers`, `weights`, `metric` and `listener`.
`dispatch_core` measures the dedicated socket taskqueue CPU in Netlink
control cases. UDP cases take `src_core`, `sink_core`, `counter_cpus`
(comma separated), `metrics` (one per path), `packets`, `payload`,
`flows` and `pps`. The first counter CPU hosts the epair worker. Per-CPU
counts include other work on that CPU.

Put one absolute sample-directory path per line in the runs file. Give the
report a new output directory.

```sh
kyua -v test_suites.routing.runs_file=/var/tmp/routing-runs.txt \
    -v test_suites.routing.report_dir=/var/tmp/routing-comparison \
    test benchmarks/native:compare
```

The report writes raw boot medians to `boot-samples.tsv` and FreeBSD ministat
output to `ministat.txt`. It reports insufficient samples for configurations
with fewer than three independent boots per side. Repeated rounds from a
single boot contribute one boot median.
