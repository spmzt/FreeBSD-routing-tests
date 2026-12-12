"""Temporary power policy for the native routing benchmark."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def cmd(*args):
    return subprocess.check_output(args, text=True).strip()


def value(key):
    return cmd("/sbin/sysctl", "-n", key)


def epp():
    names = cmd("/sbin/sysctl", "-N", "dev.hwpstate_intel").splitlines()
    keys = [k for k in names if re.fullmatch(r"dev\.hwpstate_intel\.\d+\.epp", k)]
    if not keys:
        raise RuntimeError("no Intel HWP EPP controls found")
    values = cmd("/sbin/sysctl", "-n", *keys).splitlines()
    if len(values) != len(keys): raise RuntimeError("incomplete EPP read")
    return dict(zip(keys, map(int, values)))


def running():
    status = subprocess.run(["/usr/sbin/service", "powerd", "onestatus"],
                            capture_output=True,
                            text=True)
    if status.returncode == 0:
        return True
    if "not running" in status.stdout + status.stderr:
        return False
    raise RuntimeError("cannot determine powerd status: " + status.stdout + status.stderr)


def snapshot():
    return dict(boot=value("kern.boottime"),
                kernel=value("kern.version"),
                ac=int(value("hw.acpi.acline")),
                package_control=value("machdep.hwpstate_pkg_ctrl"),
                epp=epp(),
                running=running(),
                enable=cmd("/usr/sbin/sysrc", "-n", "powerd_enable"),
                flags=cmd("/usr/sbin/sysrc", "-n", "powerd_flags"))


def verify(saved):
    if (value("kern.boottime") != saved["boot"] or value("hw.acpi.acline") != "1" or running()
            or value("machdep.hwpstate_pkg_ctrl") != saved["package_control"]):
        raise RuntimeError("boot, AC, or powerd status changed")
    current = epp()
    if set(current) != set(saved["epp"]) or any(current.values()):
        raise RuntimeError("benchmark requires verified EPP 0 on all HWP controls")


def apply(saved):
    if saved["ac"] != 1:
        raise RuntimeError("benchmark requires AC power")
    if saved["running"]:
        cmd("/usr/sbin/service", "powerd", "onestop")
    for key in saved["epp"]:
        cmd("/sbin/sysctl", key + "=0")
    verify(saved)


def restore(saved):
    if value("kern.boottime") != saved["boot"]:
        raise RuntimeError("refusing to restore state from another boot")
    before = saved["epp"]
    if set(before) != set(
            epp()) or not all(type(n) is int and 0 <= n <= 255 for n in before.values()):
        raise RuntimeError("saved EPP state does not match this host")
    errors = []
    for key, n in before.items():
        try:
            cmd("/sbin/sysctl", f"{key}={n}")
        except Exception as exc:
            errors.append(str(exc))
    if saved["running"] and not running():
        cmd("/usr/sbin/service", "powerd", "onestart")
    if errors or epp() != before or running() != saved["running"]:
        raise RuntimeError("power restoration needs verification: " + str(errors))


@contextlib.contextmanager
def lock():
    if os.geteuid() != 0:
        raise RuntimeError("native benchmark power control requires root")
    with open("/var/run/nhgrp-benchmark-power.lock", "a") as fd:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


@contextlib.contextmanager
def controlled(output):
    with lock():
        saved = snapshot()
        if saved["ac"] != 1:
            raise RuntimeError("connect AC power before starting")
        state = Path(output) / "power-before.json"
        with state.open("x") as f:
            json.dump(saved, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        try:
            apply(saved)
            yield lambda: verify(saved)
        finally:
            restore(saved)
            (Path(output) / "power-restored.json").write_text(json.dumps(snapshot(), indent=2))
