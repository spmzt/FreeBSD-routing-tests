"""Native UDP egress measurement with per-CPU counters."""
from contextlib import contextmanager, ExitStack
import json
import os
import re
import subprocess
import time
from bench import BASE, Counters, EVENTS, call, link_jails


def ip(af, leg, suffix):
    return f"198.18.{leg}.{suffix}" if af == 4 else f"2001:db8:{leg+1:x}::{suffix}"


@contextmanager
def topology(af, metrics, weighted):
    names = [
        f"routing_{os.environ['ROUTING_RUN_ID']}_{role}" for role in ("src", "router", "sink")
    ]
    src, router, sink = names
    proto = "-inet" if af == 4 else "-inet6"
    dest = "198.19.0.1" if af == 4 else "2001:db8:ffff::1"
    with ExitStack() as cleanup:
        for j in names:
            call("jail", "-c", "name=" + j, "vnet", "persist", "path=/", "allow.raw_sockets")
            cleanup.callback(call, "jail", "-r", j)
            call("sysctl", "-j", j, "net.inet6.ip6.dad_count=0",
                 "net.inet6.ip6.auto_linklocal=0")
            call("ifconfig", "-j", j, "lo0", "up")
        links = []
        for leg, (left, right) in enumerate([(src, router)] + [(router, sink)] * len(metrics)):
            a, b = link_jails(cleanup, left, right, leg)
            for dev, j, k in ((a, left, 1), (b, right, 2)):
                attr = "inet" if af == 4 else "inet6"
                if af == 6:
                    # IPv6 forwarding and neighbor discovery need a link-local address.
                    call("ifconfig", "-j", j, dev, "inet6", "auto_linklocal")
                call("ifconfig", "-j", j, dev, attr,
                     ip(af, leg, k) + ("/30" if af == 4 else "/64"), "up")
            if leg: links.append(a)
        family = "inet" if af == 4 else "inet6"
        alg = f"net.route.algo.{family}.algo"
        call("sysctl", "-j", router, f"{alg}=radix{af}")
        if call("sysctl", "-j", router, "-n", alg) != f"radix{af}" or call(
                "sysctl", "-j", router, "-n", "net.route.multipath") != "1":
            raise RuntimeError("unexpected router FIB configuration")
        call("sysctl", "-j", router, f"net.{family}.ip{'' if af==4 else '6'}.forwarding=1")
        call("ifconfig", "-j", sink, "lo0", family, dest + ("/32" if af == 4 else "/128"),
             "alias")

        def route(j, *args):
            call("jexec", j, "/sbin/route", "-n", *args)

        route(src, "add", proto, "-host", dest, ip(af, 0, 2))
        # Creating a group enables the source VNET's native UDP 5-tuple hash.
        # The probe prefix is disjoint from the single path to the measured sink.
        unused = "198.19.0.250" if af == 4 else "2001:db8:ffff::250"
        for metric in (1, 20):
            route(src, "add", proto, "-host", unused, ip(af, 0, 2), "-metric", str(metric))
        if call("sysctl", "-j", src, "-n", "net.route.hash_outbound") != "1":
            raise RuntimeError("source VNET has no flow hash")
        for leg, metric in enumerate(metrics, 1):
            args = ["add", proto, "-host", dest, ip(af, leg, 2)]
            if weighted: args += ["-weight", str(leg)]
            if metric: args += ["-metric", str(metric)]
            route(router, *args)
        route(sink, "add", proto, "-host", ip(af, 0, 1), ip(af, 1, 1))
        yield src, router, sink, dest, links


@contextmanager
def pin_worker(core, output):
    rows = (line.split(maxsplit=1)
            for line in call("ps", "-axH", "-o", "tid,tdname").splitlines())
    ids = [row[0] for row in rows if row[1:] == ["epair_task"]]
    if len(ids) != 1:
        raise RuntimeError(f"expected one non-RSS epair worker, found {ids}")
    tid = ids[0]

    def mask():
        first = call("cpuset", "-g", "-t", tid).splitlines()[0]
        return re.fullmatch(r"tid [0-9]+ mask: ([0-9, -]+)", first).group(1).replace(" ", "")

    original = mask()
    (output / "worker-before.json").write_text(
        json.dumps(dict(tid=tid, mask=original, core=core)))
    try:
        call("cpuset", "-l", str(core), "-t", tid)
        if mask() != str(core):
            raise RuntimeError("epair worker affinity mismatch")
        yield
    finally:
        call("cpuset", "-l", original, "-t", tid)
        if mask() != original:
            raise RuntimeError("epair worker affinity restoration failed")
        (output / "worker-restored.json").write_text(json.dumps(dict(tid=tid, mask=original)))


def packets(j, links):
    result = []
    for dev in links:
        data = json.loads(call("jexec", j, "netstat", "--libxo", "json", "-n", "-I", dev))
        row = next(v for v in data["statistics"]["interface"]
                   if v["network"].startswith("<Link#"))
        result.append(row["sent-packets"])
    return result


def ready(p):
    if p.stdout.readline().strip() != "READY":
        raise RuntimeError("UDP endpoint failed before start")


def run_round(a, net, measured):
    src, router, sink, addr, links = net
    args = [
        str(a.af), addr,
        str(a.packets if measured else min(2048, a.packets)),
        str(a.flows),
        str(a.payload),
        str(a.pps)
    ]
    with ExitStack() as clean:

        def child(core, j, role):
            p = subprocess.Popen(
                [
                    "cpuset", "-l",
                    str(core), "jexec", j,
                    str(BASE / ("udp-withdraw" if a.withdraw else "udp-rate")), role, *args
                ],
                stdout=subprocess.PIPE,
                stdin=subprocess.PIPE,
                text=True,
                env={
                    **os.environ,
                    **({
                        "NHGRP_NOTIFY_MIDPOINT": "1"
                    } if a.withdraw and measured and role == "tx" else {})
                })

            def finish():
                if p.poll() is None: p.kill()
                p.wait()
                p.stdin.close()
                p.stdout.close()

            clean.callback(finish)
            ready(p)
            return p

        tx = child(a.src_core, src, "tx")
        scopes = {}
        if measured:
            for cpu in a.counter_cpus:
                c = Counters(0, EVENTS[a.events], cpu)
                clean.callback(c.close)
                scopes[cpu] = c
        before = packets(router, links)
        rx = child(a.sink_core, sink, "rx")
        for c in scopes.values():
            c.start()
        t0 = time.monotonic_ns()
        withdrawn = []
        withdraw_ns = None

        def restore_paths():
            for args in withdrawn:
                call("jexec", router, "/sbin/route", "-n", "add", *args)

        clean.callback(restore_paths)
        if a.withdraw and measured:
            tx.stdin.write("go\n")
            tx.stdin.flush()
            if tx.stdout.readline().strip() != "MIDPOINT":
                raise RuntimeError("sender did not signal midpoint")
            begin = time.monotonic_ns()
            metrics = list(map(int, a.metrics.split(",")))
            for leg, metric in enumerate(metrics, 1):
                if metric != min(metrics):
                    continue
                route_args = [
                    "-inet" if a.af == 4 else "-inet6", "-host", addr,
                    ip(a.af, leg, 2)
                ]
                call("jexec", router, "/sbin/route", "-n", "delete", *route_args)
                withdrawn.append(route_args + (["-metric", str(metric)] if metric else []) +
                                 (["-weight", str(leg)] if a.weighted else []))
            withdraw_ns = time.monotonic_ns() - begin
            trigger = None
        else:
            trigger = "go\n"
        sent, _ = tx.communicate(trigger,
                                 timeout=max(120, 2 * int(args[2]) / max(a.pps, 1000) + 30))
        received, _ = rx.communicate(None if a.withdraw else "stop\n", timeout=15)
        window = time.monotonic_ns() - t0
        raw = {cpu: c.stop() for cpu, c in scopes.items()}
        if tx.returncode or rx.returncode: raise RuntimeError("UDP endpoint failed")
        out = {**json.loads(sent), **json.loads(received)}
        if out["sent"] != int(args[2]) or out["duplicates"] or not out["received"]:
            raise RuntimeError(f"invalid UDP sequence counts: {out}")
        if measured and a.pps and not a.withdraw and out["received"] != out["sent"]:
            raise RuntimeError(f"paced transit lost packets: {out}")
        after = packets(router, links)
        out.update(egress_packets=[y - x for x, y in zip(before, after)],
                   pmc_by_cpu=raw,
                   counter_window_ns=window,
                   dropped=out["sent"] - out["received"])
        if withdraw_ns is not None:
            out["withdraw_ns"] = withdraw_ns
            backup_packets = sum(n for n, metric in zip(out["egress_packets"], metrics)
                                 if metric > min(metrics))
            if backup_packets < a.packets // 4:
                raise RuntimeError("insufficient traffic on backup tier after withdrawal")
        return out
