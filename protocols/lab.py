"""Exercise the five-router topology created by the ATF test program."""

import argparse
from contextvars import ContextVar
import ipaddress
import json
from pathlib import Path
import re
import shutil
import signal
import subprocess
import time

import config
import mrt
from topology import BGP_HOST, EDGES, MASK, MRT_HOST, NODES, OSPF_HOST, links


# A read-only control command can block while a daemon processes a full RIB.
# Account for that command in the same deadline as the convergence check.
poll_deadline = ContextVar("poll_deadline", default=None)


def remaining_time():
    deadline = poll_deadline.get()
    return None if deadline is None else max(0, deadline - time.monotonic())


def run(*args, check=True):
    result = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=remaining_time())
    if check and result.returncode:
        raise RuntimeError(f"{' '.join(map(str, args))}\n{result.stdout}{result.stderr}")
    return result.stdout


def inside(node, *args, **kwargs):
    return run("jexec", node, *args, **kwargs)


def wait(description, probe, timeout=40):
    end = time.monotonic() + timeout
    token = poll_deadline.set(end)
    try:
        while True:
            try:
                ok, observed = probe()
                if ok:
                    return
            except (ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired) as error:
                observed = str(error)
            if time.monotonic() >= end:
                raise RuntimeError(f"{description} timed out after {timeout}s\n"
                                   f"Last observation: {observed}")
            time.sleep(0.1)
    finally:
        poll_deadline.reset(token)


class Lab:
    def __init__(self, args):
        self.backend = args.backend
        self.fib = args.fib
        self.ecmp = args.mode == "ecmp"
        self.replay = args.replay
        self.dump = args.dump
        self.sample = args.sample
        self.dir = Path(args.workdir)
        self.gobgp = args.gobgp
        self.gobgpd = args.gobgpd
        self.frr_dir = Path(args.frr_dir)
        self.processes = []
        self.feeds = {}

    def daemon(self, logfile, *command):
        with logfile.open("w") as log:
            proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        self.processes.append(proc)
        return proc

    def stop(self):
        # Stop the daemons while their interfaces and sockets still exist.
        for proc in reversed(self.processes):
            proc.terminate()
        deadline = time.monotonic() + 10
        for proc in reversed(self.processes):
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def start(self, node):
        directory = self.dir / node
        fib = self.fib if node == "core" else 0
        launch = ["jexec", node, "setfib", str(fib)]
        directory.mkdir()
        if self.backend == "frr":
            shutil.chown(directory, "frr", "frr")
        if node in EDGES:
            for name, hosts in [("ospf_lo", OSPF_HOST), ("bgp_lo", BGP_HOST)]:
                iface = run("ifconfig", "-j", node, "lo", "create").strip()
                run("ifconfig", "-j", node, iface, "name", name)
                for af, flag in [(4, "inet"), (6, "inet6")]:
                    run("ifconfig", "-j", node, name, flag,
                        f"{hosts[af]}/{MASK[af]}", "up")
            if self.replay:
                cfg = directory / "gobgp.toml"
                cfg.write_text(config.gobgp(node))
                # Separate VNETs provide separate BGP and gRPC listeners.
                self.feeds[node] = self.daemon(directory / "gobgp.log", "jexec", "sink_" + node,
                                               self.gobgpd, "-f", cfg)
        if self.backend == "bird":
            cfg = directory / "bird.conf"
            cfg.write_text(config.bird(node, self.ecmp, self.replay, fib))
            self.daemon(directory / "bird.log", *launch, "bird", "-f", "-c", cfg,
                        "-s", directory / "bird.ctl", "-P", directory / "bird.pid")
        else:
            for daemon, content in config.frr(node, self.ecmp, self.replay).items():
                cfg = directory / f"{daemon}.conf"
                cfg.write_text(content)
                options = ["-R", str(fib)] if daemon == "zebra" and fib else []
                self.daemon(directory / f"{daemon}.log", *launch, self.frr_dir / daemon,
                            *options, "-f", cfg, "-i", directory / f"{daemon}.pid",
                            "-z", directory / "zserv.api", "--vty_socket", directory,
                            "-A", "127.0.0.1")

    def cli_command(self, node, cmd):
        if self.backend == "bird":
            return ["jexec", node, "birdc", "-s", self.dir / node / "bird.ctl", cmd]
        return ["jexec", node, "vtysh", "--vty_socket", self.dir / node, "-c", cmd]

    def cli(self, node, cmd):
        return run(*self.cli_command(node, cmd))

    def neighbors(self):
        for node in NODES:
            peers = list(links(node))
            for af in (4, 6):
                if self.backend == "bird":
                    bgp = self.cli(node, "show protocols")
                    for leg in peers:
                        name = f"{leg.peer}{af}"
                        if not re.search(rf"^{name}\s+.*Established", bgp, re.M):
                            return False, (node, name, bgp)
                    ospf = self.cli(node, f"show ospf neighbors ospf{af}")
                else:
                    bgp = json.loads(self.cli(node, f"show bgp ipv{af} unicast summary json"))
                    neighbors = bgp.get(f"ipv{af}Unicast", bgp)["peers"]
                    for leg in peers:
                        ip = str(leg.address(af, remote=True).ip)
                        if neighbors.get(ip, {}).get("state") != "Established":
                            return False, (node, ip, neighbors)
                    cmd = "show ip ospf neighbor" if af == 4 else "show ipv6 ospf6 neighbor"
                    ospf = self.cli(node, cmd)
                for leg in peers:
                    rid = f"10.255.0.{NODES[leg.peer]}"
                    if not any(rid in line and "full" in line.lower() for line in ospf.splitlines()):
                        return False, (node, af, rid, ospf)
            for leg in peers:
                ready, observed = self.bfd_on(node, leg)
                if not ready:
                    return False, (node, leg.iface, observed)
        return True, ""

    def bfd_on(self, node, leg):
        # A second session on the same link must not mask a missing
        # adjacency on the other uplink.
        if self.backend == "bird":
            out = self.cli(node, "show bfd sessions")
            up = [line.split() for line in out.splitlines()]
            return any(leg.iface in row and "Up" in row for row in up), out
        peers = json.loads(self.cli(node, "show bfd peers json"))
        return any(p.get("interface") == leg.iface and p.get("status") == "up"
                   for p in peers), peers

    def paths(self, af, destination, fib=None):
        # A prefix length requests an exact match. -o returns all nexthops
        # without walking the full table for every convergence probe.
        network = ipaddress.ip_network(destination)
        fib = self.fib if fib is None else fib
        result = subprocess.run(["route", "-j", "core", "-n", "-o", f"-{af}", "get",
                                 "-fib", str(fib), str(network)], capture_output=True, text=True,
                                timeout=remaining_time())
        if result.returncode:
            if result.stderr.strip() == "route: route has not been found":
                return set()
            raise RuntimeError(f"route get {network} FIB {fib}: {result.stderr.strip()}")

        fields = dict(re.findall(r"^\s*(destination|mask|fib|nhops):\s+(\S+)", result.stdout, re.M))
        if int(fields["fib"]) != fib:
            raise RuntimeError(f"unexpected FIB for {network}: {result.stdout}")
        mask = ipaddress.ip_address(fields["mask"]) if "mask" in fields else None
        expected_mask = network.netmask if network.prefixlen < network.max_prefixlen else None
        if ipaddress.ip_address(fields["destination"]) != network.network_address or mask != expected_mask:
            raise RuntimeError(f"unexpected prefix for {network}: {result.stdout}")
        devices = re.findall(r"^\s*via [^\n]*?\biface (\S+)", result.stdout, re.M)
        if len(devices) != max(1, int(fields["nhops"])):
            raise RuntimeError(f"incomplete nexthops for {network}: {result.stdout}")
        return set(devices)

    def expect_paths(self, hosts, count, allowed, timeout=40):
        def ready():
            result = {af: self.paths(af, host) for af, host in hosts.items()}
            return all(len(p) == count and p <= allowed for p in result.values()), result
        try:
            wait(f"{hosts} expected {count} path(s) via {sorted(allowed)}", ready, timeout)
        except RuntimeError:
            for af, ip in hosts.items():
                self.report_routes(af, ip)
            raise

    def ping(self, hosts):
        for af, ip in hosts.items():
            def delivered():
                output = inside("core", "setfib", str(self.fib), "ping", f"-{af}", "-c", "1", "-t", "1", ip)
                return True, output
            try:
                wait(f"IPv{af} delivery to {ip}", delivered, 15)
            except RuntimeError:
                self.report_routes(af, ip)
                raise

    def report_routes(self, af, ip):
        family = "inet" if af == 4 else "inet6"
        prefix = ipaddress.ip_network(ip)
        for node in NODES:
            fib = self.fib if node == "core" else 0
            commands = [
                ["sysctl", "-j", node, f"net.route.algo.{family}.algo"],
                ["route", "-j", node, "-n", "-o", f"-{af}", "get", "-fib", str(fib), ip],
            ]
            if self.backend == "bird":
                commands.append(self.cli_command(node, f"show route {prefix} all"))
            else:
                family_name = "ip" if af == 4 else "ipv6"
                commands.append(self.cli_command(node, f"show {family_name} route {ip}"))
                commands.append(self.cli_command(node, f"show bgp ipv{af} unicast {prefix}"))
            for command in commands:
                try:
                    result = subprocess.run(command, capture_output=True, text=True, timeout=3)
                    print(node, " ".join(map(str, command)), result.stdout + result.stderr, flush=True)
                except (OSError, subprocess.TimeoutExpired) as error:
                    print(node, error, flush=True)

    def import_complete(self, node, af, expected):
        prefix = f"{MRT_HOST[af]}/{MASK[af]}"
        cmd = (self.gobgp, "-j", "global", "rib", "-a", f"ipv{af}")
        table = json.loads(inside("sink_" + node, *cmd, prefix))
        summary = json.loads(inside("sink_" + node, *cmd, "summary"))
        if not table.get(prefix) or summary.get("num_destination") != expected[af] + 1:
            return False, (node, prefix, summary)
        return True, ""

    def inject(self, node, af, fixture, expected):
        # Use a regular file. This CLI can treat a short read from a pipe
        # as an entire MRT record, especially with larger real RIB records.
        result = subprocess.run(["jexec", "sink_" + node, self.gobgp, "mrt", "inject",
                                 "global", "--no-ipv6" if af == 4 else "--no-ipv4",
                                 "--nexthop", "192.0.2.2" if af == 4 else "2001:db8:feed::2",
                                 fixture], capture_output=True, text=True)
        if result.returncode or "failed to parse" in (result.stdout + result.stderr).lower():
            raise RuntimeError(f"MRT injection on {node}: {result.stdout[-500:]} {result.stderr[-500:]}")
        wait(f"IPv{af} MRT import on {node}", lambda: self.import_complete(node, af, expected),
             900 if self.dump else 30)

    def check_dump_paths(self, samples, width, allowed):
        for af, nets in samples.items():
            observed = {}

            def matches(net):
                paths = observed.get(net)
                return paths is not None and len(paths) == width and paths <= allowed

            def ready():
                for net in nets:
                    observed[net] = self.paths(af, net)
                return all(matches(net) for net in nets), observed

            try:
                wait(f"IPv{af} real MRT prefixes via {allowed}", ready, 600)
            except RuntimeError:
                # The last lookup may time out while earlier probes identified
                # a different prefix with the wrong nexthops.
                print(f"Last completed IPv{af} FIB lookups: {observed}", flush=True)
                failed = next((net for net in nets if not matches(net)), nets[0])
                self.report_routes(af, failed)
                raise

    def received(self, node, af):
        """Count routes accepted from this feed at the daemon under test."""
        if self.backend == "bird":
            status = self.cli(node, f"show protocols all feed{af}")
            match = re.search(r"Routes:\s+(\d+) imported", status)
            if not match:
                raise ValueError(f"missing feed{af} channel statistics: {status}")
            return int(match[1])
        status = json.loads(self.cli(node, f"show bgp ipv{af} unicast summary json"))
        peers = status.get(f"ipv{af}Unicast", status)["peers"]
        peer = "192.0.2.2" if af == 4 else "2001:db8:feed::2"
        return int(peers[peer]["pfxRcd"])

    def feed_ready(self, node):
        out = inside("sink_" + node, self.gobgp, "-j", "neighbor")
        peers = json.loads(out)
        return len(peers) == 2 and all(p["state"]["session_state"] == 6
                                       for p in peers), out

    def exercise(self):
        if self.sample:
            sample = self.dir / "sample.mrt"
            mrt.subset(self.dump, sample, self.sample)
            print(f"MRT {self.dump}, sample up to {self.sample} prefixes per family", flush=True)
            self.dump = sample
        counts, samples = mrt.inventory(self.dump) if self.dump else ({4: 0, 6: 0}, {})
        if self.dump:
            print(f"MRT distinct prefixes {counts}, sample {samples}", flush=True)
        for node in NODES:
            self.start(node)
        wait("BGP established, OSPF full and BFD up on every router", self.neighbors, 90)
        both = {"to_transit1", "to_transit2"}
        width = 2 if self.ecmp else 1
        for hosts in (BGP_HOST, OSPF_HOST):
            self.expect_paths(hosts, width, both)
            self.ping(hosts)

        if self.fib:
            for af in (4, 6):
                for host in (BGP_HOST[af], OSPF_HOST[af]):
                    zero = self.paths(af, host, fib=0)
                    if zero:
                        raise RuntimeError(f"FIB 1 route leaked into FIB 0: {zero}")
        if self.replay:
            fixture = self.dir / "fixture.mrt"
            mrt.write_fixture(fixture, self.dump)
            for node in EDGES:
                wait(f"GoBGP sessions on {node}", lambda: self.feed_ready(node))
                for af in (4, 6):
                    self.inject(node, af, fixture, counts)
                    if self.dump:
                        expected = counts[af] + 1  # The additional sink prefix.
                        def received_all():
                            actual = self.received(node, af)
                            return actual == expected, f"{actual} of {expected} accepted"
                        wait(f"{node} IPv{af} routes from GoBGP", received_all, 900)
                        print(f"{node} IPv{af} accepted {expected} feed destinations", flush=True)
            self.check_dump_paths(samples, width, both)
            self.expect_paths(MRT_HOST, width, both)
            self.ping(MRT_HOST)

        # Disable the remote end. core must detect the lost peer while
        # its own interface is still administratively up.
        run("ifconfig", "-j", "transit1", "to_core", "down")
        lost, survivor = links("core")
        def bfd_failover():
            down, lost_state = self.bfd_on("core", lost)
            up, surviving_state = self.bfd_on("core", survivor)
            return not down and up, (lost_state, surviving_state)
        wait("BFD detects the failed uplink and keeps the other session", bfd_failover, 15)
        for hosts in (OSPF_HOST, BGP_HOST):
            self.expect_paths(hosts, 1, {"to_transit2"}, 15)
            self.ping(hosts)
        if self.replay:
            self.expect_paths(MRT_HOST, 1, {"to_transit2"})
            self.ping(MRT_HOST)
        run("ifconfig", "-j", "transit1", "to_core", "up")
        wait("peer recovery", self.neighbors, 90)
        self.expect_paths(OSPF_HOST, width, both)
        self.expect_paths(BGP_HOST, width, both)

        if self.replay:
            self.expect_paths(MRT_HOST, width, both)
            # Terminate each feed inside its own VNET. Only the BGP
            # sessions carrying replayed prefixes should disappear.
            for node in EDGES:
                feed = self.feeds[node]
                if feed.poll() is not None:
                    raise RuntimeError(f"{node} feed exited before withdrawal: {feed.returncode}")
                feed.terminate()
                remaining = 1 if node == "edge1" else 0
                self.expect_paths(MRT_HOST, remaining, {"to_transit2"}, 600 if self.dump else 40)
                self.check_dump_paths(samples, remaining, {"to_transit2"})
            self.expect_paths(BGP_HOST, width, both)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("backend", choices=["bird", "frr"])
    parser.add_argument("mode", choices=["single", "ecmp"])
    parser.add_argument("workdir")
    parser.add_argument("--fib", type=int, choices=[0, 1], default=0)
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("--dump")
    parser.add_argument("--sample", type=int)
    parser.add_argument("--gobgp", default="gobgp")
    parser.add_argument("--gobgpd", default="/usr/local/libexec/gobgpd")
    parser.add_argument("--frr-dir", default="/usr/local/lib/frr")
    def interrupted(signum, frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, interrupted)
    lab = Lab(parser.parse_args())
    try:
        lab.exercise()
    except Exception:
        for log in sorted(lab.dir.glob("*/*.log")):
            with log.open("rb") as stream:
                stream.seek(max(0, log.stat().st_size - 1600))
                print(log, stream.read().decode(errors="replace"), flush=True)
        raise
    finally:
        lab.stop()
