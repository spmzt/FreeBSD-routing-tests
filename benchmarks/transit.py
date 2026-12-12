"""Sample egress counters and coordinate the two UDP endpoints."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys


def counters(interfaces):
    values = []
    for iface in interfaces:
        output = subprocess.check_output(["netstat", "-I", iface, "-nWb"], text=True)
        rows = [line.split() for line in output.splitlines()]
        column = rows[0].index("Opkts")
        row = next(row for row in rows[1:] if row[2].startswith("<Link"))
        values.append(int(row[column]))
    return values


def endpoint(stack, jail, role, args, changing):
    binary = "udp-withdraw" if changing else "udp-rate"
    proc = subprocess.Popen(["jexec", jail, Path(binary).resolve(), role, *args],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                            env={**os.environ, "NHGRP_NOTIFY_MIDPOINT": "1"})
    def finish():
        if proc.poll() is None:
            proc.kill()
        proc.wait()
    stack.callback(finish)
    if proc.stdout.readline().strip() != "READY":
        raise RuntimeError(f"{role} did not become ready")
    return proc


def transit(af, dest, count, flows, payload, pps, mode, *legs):
    changing = mode in ("withdraw", "primed")
    interfaces = [leg.split(",")[0] for leg in legs]
    gateways = [leg.split(",")[1] for leg in legs]
    metrics = [int(leg.split(",")[2]) for leg in legs]
    primary = min(metrics)
    if mode == "primed":
        for gw in gateways:
            subprocess.run(["ping", f"-{af}", "-c1", "-t2", gw], check=True,
                           stdout=subprocess.DEVNULL)
    args = [af, dest, count, flows, payload, pps]
    with ExitStack() as stack:
        tx = endpoint(stack, "source", "tx", args, changing)
        rx = endpoint(stack, "sink", "rx", args, changing)
        before = counters(interfaces)
        tx.stdin.write("go\n")
        tx.stdin.flush()
        if changing:
            if tx.stdout.readline().strip() != "MIDPOINT":
                raise RuntimeError("missing withdrawal signal")
            for gw, metric in zip(gateways, metrics):
                if metric == primary:
                    subprocess.run(["route", "-n", f"-{af}", "delete", "-host",
                                    dest, gw], check=True)
        sent, _ = tx.communicate(timeout=120)
        received, _ = rx.communicate(timeout=30) if changing else rx.communicate("done\n", timeout=30)
        if tx.returncode or rx.returncode:
            raise RuntimeError(f"UDP endpoint status tx={tx.returncode} rx={rx.returncode}")
        delta = [v - old for v, old in zip(counters(interfaces), before)]
        sample = {**json.loads(sent), **json.loads(received), "egress_packets": delta}
        print(json.dumps(sample), flush=True)
        if sample["sent"] != int(count) or sample["duplicates"] or not sample["received"]:
            raise RuntimeError("invalid UDP sequence counts")
        if mode == "paced" and sample["received"] != sample["sent"]:
            raise RuntimeError("paced transit lost packets")
        if changing and sum(v for m, v in zip(metrics, delta) if m > primary) < int(count) // 4:
            raise RuntimeError(f"insufficient backup traffic: {delta}")


if __name__ == "__main__":
    transit(*sys.argv[1:])
