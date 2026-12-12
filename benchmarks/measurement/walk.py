"""Measure a single route-table walk in a fresh VNET."""
import subprocess
from bench import BASE, Counters, EVENTS, call, jails, thermal


def sample(a, verify):
    with jails() as jail:
        dev, = [x for x in call("ifconfig", "-j", jail, "-l").split() if x.startswith("epair")]
        proc = subprocess.Popen([
            "cpuset", "-l",
            str(a.core), "jexec", jail,
            str(BASE / "walk"), dev,
            str(a.routes),
            str(a.width),
            str(a.tiers), a.weights, a.action
        ],
                                stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE,
                                text=True)
        try:
            if proc.stdout.readline().strip() != f"READY {proc.pid}":
                raise RuntimeError("failed to populate/verify table")
            temps = thermal([a.core])
            verify()
            c = Counters(proc.pid, EVENTS[a.events])
            try:
                c.start()
                proc.stdin.write("go\n")
                proc.stdin.flush()
                done = proc.stdout.readline().split()
                counts = c.stop()
            finally:
                c.close()
            if len(done) != 2 or done[0] != "DONE":
                raise RuntimeError("walk did not finish")
            proc.communicate("next\n", timeout=120)
            if proc.returncode:
                raise RuntimeError("post-walk route count mismatch")
            return dict(walk=a.action, elapsed_ns=int(done[1]), pmc=counts, case_start=temps)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdin.close()
            proc.stdout.close()
