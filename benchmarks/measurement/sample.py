"""Collect one native Kyua benchmark case and preserve its raw samples."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import signal

import bench
import forward
import power
import walk


def record(path, data):
    path.write_text(json.dumps(data, indent=2, default=str) + "\n")


def measure(args):
    bench.verify_kernel(args.revision, args.kernconf)
    cpus = {args.core}
    if args.kind == "udp":
        cpus = {args.src_core, args.sink_core, *args.counter_cpus}
    if args.dispatch_core is not None:
        cpus.add(args.dispatch_core)
    for cpu in cpus:
        bench.core_ok(cpu)
    record(
        args.out / "manifest.json", {
            "args": vars(args),
            "boot": power.value("kern.boottime"),
            "kernel": power.value("kern.version"),
            "events": bench.EVENTS[args.events],
            "topology": power.value("kern.sched.topology_spec"),
        })
    with ExitStack() as stack:
        verify = stack.enter_context(power.controlled(args.out))
        raw = stack.enter_context((args.out / "raw.jsonl").open("x"))
        if args.kind == "control":
            jail = stack.enter_context(bench.jails())
            case = (args.api, args.af, args.width, args.metric, args.tiers, args.weights)
        elif args.kind == "udp":
            metrics = list(map(int, args.metrics.split(",")))
            net = stack.enter_context(forward.topology(args.af, metrics, args.weighted))
            stack.enter_context(forward.pin_worker(args.counter_cpus[0], args.out))
            bench.call("jexec", net[0], "ping", f"-{args.af}", "-c1", "-t3",
                       forward.ip(args.af, 0, 2))
            for leg, metric in enumerate(metrics, 1):
                if args.prime_neighbors or not args.withdraw or metric == min(metrics):
                    bench.call("jexec", net[1], "ping", f"-{args.af}", "-c1", "-t3",
                               forward.ip(args.af, leg, 2))
        for trial in range(args.rounds + 1):
            verify()
            thermal = bench.thermal(cpus)

            def emit(row):
                row.update(round=trial, warmup=trial == 0, case_start=thermal)
                raw.write(json.dumps(row) + "\n")
                raw.flush()

            if args.kind == "control":
                with bench.listener(jail, case, args):
                    bench.measure(jail, case, args, emit)
            elif args.kind == "walk":
                emit(walk.sample(args, verify))
            else:
                emit(forward.run_round(args, net, trial != 0))
            verify()
    (args.out / "COMPLETE").touch(exist_ok=False)


def cpu_list(text):
    values = list(map(int, text.split(",")))
    if min(values) < 0 or len(set(values)) != len(values):
        raise ValueError("expected distinct nonnegative CPU numbers")
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=["control", "walk", "udp"])
    parser.add_argument("out", type=Path)
    parser.add_argument("side", choices=["before", "after"])
    parser.add_argument("revision")
    parser.add_argument("--kernconf", default="GENERIC-NODEBUG")
    parser.add_argument("--af", choices=[4, 6], type=int, default=4)
    parser.add_argument("--api", choices=["rs", "nl"], default="rs")
    parser.add_argument("--events", choices=bench.EVENTS, default="core")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--routes", type=int, default=128)
    parser.add_argument("--width", type=int, default=1)
    parser.add_argument("--tiers", type=int, default=1)
    parser.add_argument("--metric", choices=[0, 1, 20], type=int, default=1)
    parser.add_argument("--weights",
                        choices=["equal", "weighted", "shared-gateway", "constant", "varied"],
                        default="equal")
    parser.add_argument("--action", choices=["down", "delete-address"], default="down")
    parser.add_argument("--group-request", action="store_true")
    parser.add_argument("--listener", choices=["nl", "rs"])
    parser.add_argument("--core", type=int, default=0)
    parser.add_argument("--dispatch-core", type=int)
    parser.add_argument("--src-core", type=int, default=1)
    parser.add_argument("--sink-core", type=int, default=2)
    parser.add_argument("--counter-cpus", type=cpu_list)
    parser.add_argument("--metrics", default="1,1,20,20")
    parser.add_argument("--weighted", action="store_true")
    parser.add_argument("--withdraw", action="store_true")
    parser.add_argument("--prime-neighbors", action="store_true")
    parser.add_argument("--packets", type=int, default=100000)
    parser.add_argument("--flows", type=int, default=64)
    parser.add_argument("--payload", type=int, default=64)
    parser.add_argument("--pps", type=int, default=20000)
    args = parser.parse_args()
    if args.counter_cpus is None:
        args.counter_cpus = [args.core]
    if not (1 <= args.rounds <= 100 and 1 <= args.routes <= 1000000
            and 1 <= args.tiers <= min(2, args.width) and args.width <= 64):
        parser.error("invalid route count, rounds, tiers or width")
    if args.dispatch_core is not None and (args.api != "nl" or args.group_request or args.core
                                           == args.dispatch_core or args.events == "latency"):
        parser.error("dispatch counters need Netlink, hardware events and a separate CPU")
    if args.group_request and args.tiers != 1:
        parser.error("whole-group measurement requires one tier")
    if args.kind == "udp":
        metrics = [int(x) for x in args.metrics.split(",")]
        if (not 1 <= len(metrics) <= 64 or min(metrics) < 0 or args.src_core == args.sink_core
                or not 1 <= args.flows <= 4096 or not 16 <= args.payload <= 1452
                or not 1 <= args.packets <= 10000000 or args.pps < 0):
            parser.error("invalid UDP workload")
        if args.withdraw and (args.pps == 0 or len(set(metrics)) != 2):
            parser.error("withdrawal needs paced traffic and two tiers")

    def interrupted(signum, frame):
        raise KeyboardInterrupt

    for signum in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, interrupted)
    measure(args)


if __name__ == "__main__":
    main()
