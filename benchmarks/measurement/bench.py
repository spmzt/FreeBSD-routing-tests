#!/usr/local/bin/python3
"""Native FreeBSD routing control-plane runner and measurement gates."""
from contextlib import contextmanager, ExitStack
import ctypes as C
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import power

BASE = Path.cwd()
EVENTS = {
    "core": ["inst_retired.any", "cpu_clk_unhalted.thread"],
    "loads": [
        "mem_inst_retired.all_loads", "mem_load_retired.l1_miss", "mem_load_retired.l2_miss",
        "mem_load_retired.l3_miss"
    ],
    "branch": [
        "br_inst_retired.all_branches", "br_misp_retired.all_branches",
        "dtlb_load_misses.walk_completed"
    ],
    "latency": [],
}


def call(*args):
    return subprocess.check_output(args, text=True).strip()


def verify_kernel(revision, kernconf):
    release = power.value("kern.version").split(":", 1)[0]
    if not re.fullmatch(r"[0-9a-f]{7,40}", revision):
        raise ValueError("native_revision must be a Git object name in hex")
    if (power.value("kern.vm_guest") != "none" or power.value("kern.ident") != kernconf
            or revision not in release or "-dirty" in release):
        raise RuntimeError(f"expected native {kernconf} {revision}, got {release}")


def thermal(cores):
    result = {}
    for key in [
            "hw.acpi.acline", "dev.cpu.0.freq",
            *[f"dev.cpu.{cpu}.temperature" for cpu in sorted(set(cores))]
    ]:
        p = subprocess.run(["sysctl", "-n", key], capture_output=True, text=True)
        if p.returncode == 0: result[key] = p.stdout.strip()
    return result


def core_ok(core):
    code = "import ctypes,sys;sys.exit(0 if ctypes.CDLL(sys.argv[1]).p_core() else 1)"
    subprocess.run(
        ["cpuset", "-l",
         str(core), sys.executable, "-c", code,
         str(BASE / "counters.so")],
        check=True)


def link_jails(cleanup, left, right, leg):
    # The left VNET owns the clone. Removing that jail also destroys the
    # pair if ATF has to clean up an interrupted benchmark.
    a = call("ifconfig", "-j", left, "epair", "create")
    cleanup.callback(call, "ifconfig", "-j", left, a, "destroy")
    b = f"rt{os.environ['ROUTING_RUN_ID']}b{leg}"
    call("ifconfig", "-j", left, a[:-1] + "b", "name", b)
    call("ifconfig", b, "-vnet", left)
    call("ifconfig", b, "vnet", right)
    return a, b


@contextmanager
def jails():
    with ExitStack() as stack:
        bench, sink = (f"routing_{os.environ['ROUTING_RUN_ID']}_{role}"
                       for role in ("bench", "sink"))
        for jail, host in ((bench, "nhgrp-bench"), (sink, "nhgrp-sink")):
            call("jail", "-c", "name=" + jail, "host.hostname=" + host, "vnet", "persist",
                 "path=/", "allow.raw_sockets")
            stack.callback(call, "jail", "-r", jail)
        a, b = link_jails(stack, bench, sink, 0)
        call("ifconfig", "-j", sink, b, "up")
        call("ifconfig", "-j", bench, "lo0", "inet", "127.0.0.1/8", "up")
        call("ifconfig", "-j", bench, a, "inet", "192.0.2.1/24", "up")
        call("ifconfig", "-j", bench, a, "inet6", "2001:db8:1::1/64", "-tentative")
        for af, algo in (("inet", "radix4"), ("inet6", "radix6")):
            key = f"net.route.algo.{af}.algo"
            call("sysctl", "-j", bench, f"{key}={algo}")
            if call("sysctl", "-j", bench, "-n", key) != algo:
                raise RuntimeError("FIB algorithm changed")
        if call("sysctl", "-j", bench, "-n", "net.route.multipath") != "1":
            raise RuntimeError("multipath processing disabled in test VNET")
        yield bench


class Counters:

    def __init__(self, pid, names, cpu=-1):
        self.lib = C.CDLL(str(BASE / "counters.so"), use_errno=True)
        self.ids = {}
        self.initial = {}
        try:
            for event in names:
                ident = C.c_uint32()
                self.check(self.lib.allocate_event(event.encode(), pid, cpu, C.byref(ident)),
                           event)
                self.ids[event] = ident
        except BaseException:
            self.close()
            raise

    def check(self, rc, name):
        if rc != 0:
            raise OSError(C.get_errno(), name + ": " + os.strerror(C.get_errno()))

    def start(self):
        for name, ident in self.ids.items():
            self.check(self.lib.pmc_start(ident), name)
            # A system-wide PMC resumes from its saved stop value.
            value = C.c_uint64()
            self.check(self.lib.pmc_read(ident, C.byref(value)), name)
            self.initial[name] = value.value

    def stop(self):
        out = {}
        for name, ident in self.ids.items():
            self.check(self.lib.pmc_stop(ident), name)
            v = C.c_uint64()
            self.check(self.lib.pmc_read(ident, C.byref(v)), name)
            out[name] = (v.value - self.initial[name]) % (1 << 64)
        return out

    def close(self):
        for ident in self.ids.values():
            self.lib.pmc_release(ident)
        self.ids.clear()


def netlink_threads():
    rows = (line.split(maxsplit=1)
            for line in call("ps", "-H", "-p", "0", "-o", "tid,tdname").splitlines())
    return {row[0] for row in rows if len(row) == 2 and row[1].startswith("netlink_socket")}


@contextmanager
def listener(jail, case, a):
    if a.listener is None:
        yield
        return
    proc = subprocess.Popen([
        "cpuset", "-l",
        str(a.sink_core), "jexec", jail,
        str(BASE / "listener"), a.listener,
        str(case[1]),
        str(a.routes)
    ],
                            stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE,
                            text=True)
    try:
        if proc.stdout.readline().strip() != "READY":
            raise RuntimeError("listener startup failed")
        yield
        result, _ = proc.communicate("stop\n", timeout=10)
        with (a.out / "notifications.jsonl").open("a") as f:
            f.write(json.dumps({"case": case, **json.loads(result)}) + "\n")
        if proc.returncode:
            raise RuntimeError("listener missed benchmark prefixes")
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        proc.stdin.close()
        proc.stdout.close()


def measure(bench, case, a, emit):
    api, af, width, metric, tiers, weight = case
    latency = a.events == "latency"
    command = [
        "cpuset", "-l",
        str(a.core), "jexec", bench,
        str(BASE / ("group" if a.group_request else "control")), api,
        str(af),
        str(a.routes),
        str(width),
        str(metric),
        str(tiers), weight, "latency" if latency else "count"
    ]
    kernel_threads = netlink_threads() if a.dispatch_core is not None else set()
    p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def send(line):
        p.stdin.write(line + "\n")
        p.stdin.flush()

    try:
        ident = p.stdout.readline().split()
        if len(ident) != 2 or ident[0] != "WORKER" or int(ident[1]) != p.pid:
            raise RuntimeError(f"worker PID handshake failed: {ident}")
        if a.dispatch_core is None:
            counts = Counters(p.pid, EVENTS[a.events])
        else:
            # There is exactly one new NETLINK_ROUTE socket in this worker.
            added = netlink_threads() - kernel_threads
            if len(added) != 1:
                raise RuntimeError(f"could not identify private socket thread: {added}")
            tid = added.pop()
            call("cpuset", "-l", str(a.dispatch_core), "-t", tid)
            if call("cpuset", "-g", "-t",
                    tid).splitlines()[0] != f"tid {tid} mask: {a.dispatch_core}":
                raise RuntimeError("Netlink worker affinity mismatch")
            counts = Counters(0, EVENTS[a.events], a.dispatch_core)
        try:
            while True:
                line = p.stdout.readline().strip()
                if line == "COMPLETE":
                    break
                if not line.startswith("READY "): raise RuntimeError("missing phase: " + line)
                _, seq, name, member, n = line.split()
                counts.start()
                send("go")
                done = p.stdout.readline().split()
                raw = counts.stop()
                if len(done) != 3 or done[:2] != ["DONE", seq]:
                    raise RuntimeError("incomplete phase " + line)
                send("next")
                result = dict(api=api,
                              af=af,
                              width=width,
                              metric=metric,
                              tiers=tiers,
                              weights=weight,
                              phase=name,
                              member=int(member),
                              n=int(n),
                              elapsed_ns=int(done[2]),
                              pmc=raw)
                if latency and not name.endswith("-dump"):
                    q = p.stdout.readline().split()
                    if len(q) != 5 or q[:2] != ["PERCENTILES", seq]:
                        raise RuntimeError("missing percentiles")
                    result["latency_ns"] = dict(zip(("p50", "p95", "p99"), map(int, q[2:])))
                if a.dispatch_core is not None:
                    result["dispatch_tid"] = int(tid)
                emit(result)
        finally:
            counts.close()
        if p.wait(timeout=10): raise RuntimeError("route worker failed")
        if a.dispatch_core is not None and tid in netlink_threads():
            raise RuntimeError("private Netlink thread survived socket teardown")
    finally:
        if p.poll() is None: p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        p.stdout.close()
        p.stdin.close()
