"""ATF cleanup for an interrupted native benchmark."""

import json
from pathlib import Path
import re
import subprocess
import sys

import power


def recover(directory):
    tag = directory.name.rsplit(".", 1)[-1]
    if not re.fullmatch(r"[A-Za-z0-9]{8}", tag):
        raise ValueError(f"unrecognized native run directory {directory}")
    # Only names created with this invocation's unique tag belong to it.
    for role in ("bench", "src", "sink", "router"):
        name = f"routing_{tag}_{role}"
        if subprocess.run(["jls", "-j", name, "jid"], capture_output=True).returncode == 0:
            subprocess.run(["jail", "-r", name], check=True)
    power_state = directory / "power-before.json"
    if not power_state.exists():
        return
    with power.lock():
        saved = json.loads(power_state.read_text())
        if saved["boot"] != power.value("kern.boottime"):
            raise RuntimeError(f"state belongs to a previous boot: {directory}")
        affinity = directory / "worker-before.json"
        if affinity.is_file() and not (directory / "worker-restored.json").exists():
            worker = json.loads(affinity.read_text())
            tid = str(worker["tid"])
            threads = power.cmd("ps", "-axH", "-o", "tid=,tdname=").splitlines()
            if any(row.split() == [tid, "epair_task"] for row in threads):
                subprocess.run(["cpuset", "-l", worker["mask"], "-t", tid], check=True)
        if not (directory / "power-restored.json").exists():
            power.restore(saved)
            (directory / "power-restored.json").write_text(
                json.dumps(power.snapshot(), indent=2))


if __name__ == "__main__":
    recover(Path(sys.argv[1]))
