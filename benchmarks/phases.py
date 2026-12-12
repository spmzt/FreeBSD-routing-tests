"""Drive the acknowledged phases of the native routing benchmark workers."""

import argparse
from contextlib import ExitStack
import itertools
import subprocess


def phases(args, *command):
    # Each READY/DONE pair brackets a measured batch. The worker validates
    # route state outside the interval and exits nonzero on mismatches.
    print(" ".join(map(str, command)), flush=True)
    with ExitStack() as stack:
        listener = None
        if args.listener:
            listener = subprocess.Popen(["./listener", args.listener, str(args.af),
                                         str(args.routes)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True)
            stack.callback(stop, listener)
            if listener.stdout.readline().strip() != "READY":
                raise RuntimeError("notification listener did not become ready")
        worker = subprocess.Popen(list(map(str, command)), stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True)
        stack.callback(stop, worker)
        complete = False
        for line in worker.stdout:
            print(line.rstrip())
            kind = line.split()[0]
            if kind in ("READY", "DONE"):
                worker.stdin.write("go\n" if kind == "READY" else "next\n")
                worker.stdin.flush()
            elif kind == "COMPLETE":
                complete = True
        if worker.wait() or (not complete and args.worker != "walk"):
            raise RuntimeError(f"incomplete worker: {command}")
        if listener:
            output, _ = listener.communicate("stop\n", timeout=15)
            print(output)
            if listener.returncode:
                raise RuntimeError("missing prefix notifications")


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("worker", choices=["control", "upsert", "group", "scale", "walk"])
    parser.add_argument("api", choices=["rs", "nl"])
    parser.add_argument("af", type=int, choices=[4, 6])
    parser.add_argument("--routes", type=int, default=128)
    parser.add_argument("--widths", nargs="+", type=int, default=[1, 2, 4, 8, 64])
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--listener", choices=["rs", "nl"])
    parser.add_argument("--walk", nargs=3, metavar=("IFACE", "LAYOUT", "ACTION"))
    parser.add_argument("--shared", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.rounds <= 100 or not 1 <= args.routes <= 1000000:
        parser.error("invalid rounds or route count")
    for width in args.widths:
        if args.worker == "scale":
            total = args.routes
            batch = 512 if total == 512 else 4096
            modes = ["probe", "import", *(f"trial-{i % 31}" for i in range(args.rounds)),
                     "withdraw"]
            for mode in modes:
                phases(args, "./scale", args.api, args.af, batch, width, 1, 1,
                       mode, "count", total)
            continue
        if args.worker == "walk":
            iface, layout, action = args.walk
            phases(args, "./walk", iface, args.routes, width, 2 if width > 1 else 1,
                   layout, action)
            continue
        tiers = [1, 2] if width > 1 and args.worker != "group" else [1]
        weights = ["equal", "weighted"] if width > 1 else ["equal"]
        layouts = list(itertools.product([0, 1, 20], tiers, weights))
        if args.shared:
            layouts = [(metric, 2, "shared-gateway") for metric in (0, 1, 20)]
        for _ in range(args.rounds):
            for metric, tier, weight in layouts:
                phases(args, "./" + args.worker, args.api, args.af, args.routes,
                       width, metric, tier, weight, "latency")


if __name__ == "__main__":
    main()
