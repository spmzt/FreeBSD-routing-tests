#!/usr/local/bin/python3
"""Produce FreeBSD ministat reports from completed native routing benchmark runs."""
import argparse
from collections import defaultdict
import csv
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import tempfile

SIDES = ("before", "after")


def fields(data, names):
    return {key: data[key] for key in names.split()}


def pmc_metrics(counters, units, denominator):
    result = {f"{event}/{units}": number / denominator for event, number in counters.items()}
    cycles = counters.get("cpu_clk_unhalted.thread", 0)
    if cycles and "inst_retired.any" in counters:
        result["instructions/cycle"] = counters["inst_retired.any"] / cycles
    return result


def measurements(args, row):
    if "walk" in row:
        case = {
            "plane": "control walk",
            **fields(args, "core routes width tiers action weights events")
        }
        metrics = {
            "ns/walk": row["elapsed_ns"],
            "ns/prefix": row["elapsed_ns"] / args["routes"]
        }
        metrics.update(pmc_metrics(row["pmc"], "prefix", args["routes"]))
    elif "api" in row:
        case = {"plane": "control", **fields(args, "core routes events")}
        case["listener"] = args.get("listener")
        case["group_request"] = args.get("group_request", False)
        case["scope"] = "client-PID" if args.get(
            "dispatch_core") is None else f"netlink-worker-CPU{args['dispatch_core']}"
        case.update(fields(row, "api af width metric tiers weights phase member n"))
        n, elapsed = row["n"], row["elapsed_ns"]
        metrics = {"ns/op": elapsed / n, "ops/s": 1e9 * n / elapsed}
        metrics.update({q + "_ns": v for q, v in row.get("latency_ns", {}).items()})
        metrics.update(pmc_metrics(row["pmc"], "op", n))
    else:
        case = {
            "plane":
            "transit",
            **fields(
                args, "af metrics weighted src_core sink_core counter_cpus events packets flows pps payload")
        }
        case["withdraw"] = args.get("withdraw", False)
        case["prime_neighbors"] = args.get("prime_neighbors", False)
        metrics = {"withdraw_ns": row["withdraw_ns"]} if "withdraw_ns" in row else {}
        metrics.update(
            fields(
                row, "sent received dropped duplicates send_ns receive_span_ns "
                "counter_window_ns p50_ns p95_ns p99_ns"))
        metrics["loss_percent"] = 100 * row["dropped"] / row["sent"]
        metrics["sent_pps"] = 1e9 * row["sent"] / row["send_ns"]
        if row["received"] > 1 and row["receive_span_ns"] > 0:
            metrics["received_pps"] = 1e9 * (row["received"] - 1) / row["receive_span_ns"]
        metrics.update({
            f"egress_{i+1}_packets": n
            for i, n in enumerate(row["egress_packets"])
        })
        for cpu, counts in row["pmc_by_cpu"].items():
            for name, value in pmc_metrics(counts, "received_packet", row["received"]).items():
                metrics[f"cpu{cpu} {name}"] = value
    return json.dumps(case, sort_keys=True, separators=(",", ":")), metrics


def load_runs(dirs):
    series = defaultdict(lambda: {side: defaultdict(list) for side in SIDES})
    skipped, boot_side, revisions = [], {}, {}
    for directory in dirs:
        if not (directory / "COMPLETE").is_file():
            skipped.append(f"{directory} (incomplete)")
            continue
        manifest = json.loads((directory / "manifest.json").read_text())
        args, boot = manifest["args"], manifest["boot"]
        side = args["side"]
        release = manifest["kernel"].split(":", 1)[0]
        if (side not in SIDES or revisions.setdefault(side, release) != release
                or args.get("revision", "") not in release or "-dirty" in release
                or boot_side.setdefault(boot, side) != side):
            raise ValueError(f"{directory}: inconsistent kernel/boot identity")
        used = 0
        with (directory / "raw.jsonl").open() as rows:
            for line in rows:
                row = json.loads(line)
                if row["warmup"]:
                    continue
                case, metrics = measurements(args, row)
                for name, value in metrics.items():
                    if not math.isfinite(value):
                        raise ValueError(f"{directory}: nonfinite {name}")
                    series[case, name][side][boot].append(value)
                used += 1
        notes = directory / "notifications.jsonl"
        if notes.exists():
            repetitions = defaultdict(int)
            for line in notes.read_text().splitlines():
                event = json.loads(line)
                api, af, width, metric, tiers, weights = event["case"]
                case = json.dumps(dict(plane="notifications",
                                       api=api,
                                       af=af,
                                       width=width,
                                       metric=metric,
                                       tiers=tiers,
                                       weights=weights,
                                       listener=args["listener"],
                                       routes=args["routes"],
                                       events=args["events"]),
                                  sort_keys=True)
                repetitions[case] += 1
                if repetitions[case] == 1:
                    continue
                for name in ("adds", "deletes", "changes", "prefixes_with_add_delete"):
                    series[case, name][side][boot].append(event[name])
            if any(n != args["rounds"] + 1 for n in repetitions.values()):
                raise ValueError(f"{directory}: wrong number of listener observations")
        if not used:
            skipped.append(f"{directory} (no measured rounds)")
    return series, skipped, revisions


def ministat(scratch, data, options):
    names = []
    for side in SIDES:
        if len(data[side]) >= 3:
            (scratch / side).write_text("".join(format(v, ".17g") + "\n" for v in data[side]))
            names.append(side)
    if not names:
        return ""
    return subprocess.check_output(["/usr/bin/ministat", *options, *names],
                                   cwd=scratch,
                                   env={
                                       **os.environ, "LC_ALL": "C"
                                   },
                                   text=True)


def report(dirs, output):
    if len(set(dirs)) != len(dirs):
        raise ValueError("duplicate input run directory")
    series, skipped, revisions = load_runs(dirs)
    if not series:
        raise ValueError("no completed measured runs")
    output.mkdir(exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp, (output / "ministat.txt").open("w") as out, \
            (output / "boot-samples.tsv").open("w") as samples:
        scratch = Path(tmp)
        table = csv.writer(samples, delimiter="\t", quoting=csv.QUOTE_MINIMAL)
        table.writerow(["case", "metric", "side", "boot", "round_observations", "boot_median"])
        out.write("FreeBSD ministat\n")
        for side, release in revisions.items():
            out.write(f"{side} {release}\n")
        out.write("Each A/B input value is the median of measured rounds on one boot. "
                  "95% intervals are per comparison.\n")
        for path in dirs:
            out.write(f"Input {path}\n")
        for warning in skipped:
            out.write(f"Skipped {warning}\n")
        compared = 0
        for (case, metric), sides in sorted(series.items()):
            out.write(f"\n{case}\n{metric}\n")
            medians = {side: [] for side in SIDES}
            rounds = {side: [] for side in SIDES}
            for side in SIDES:
                for boot, values in sorted(sides[side].items()):
                    mid = statistics.median(values)
                    medians[side].append(mid)
                    rounds[side].extend(values)
                    table.writerow([case, metric, side, boot, len(values), format(mid, ".17g")])
            if all(len(medians[s]) >= 3 for s in SIDES):
                out.write(ministat(scratch, medians, ["-A", "-c", "95"]))
                if not any(medians["before"]):
                    out.write(
                        "The baseline is zero. Only the absolute difference is interpretable.\n"
                    )
                compared += 1
            else:
                out.write(
                    f"Insufficient independent boots for A/B: before={len(medians['before'])}, "
                    f"after={len(medians['after'])}.\n")
                out.write("Measured rounds, descriptive only: "
                          f"before={len(rounds['before'])}, after={len(rounds['after'])}.\n")
                text = ministat(scratch, rounds, ["-n"])
                out.write(text)
                for side in SIDES:
                    if len(rounds[side]) < 3:
                        out.write(f"{side} has fewer than three samples {rounds[side]}\n")
        out.write(
            f"\n{compared}/{len(series)} measured case/metric series have boot-level comparisons.\n"
        )
    print(output / "ministat.txt")
    print(output / "boot-samples.tsv")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="new output directory")
    parser.add_argument("runs", nargs="+", type=Path, help="before and after run directories")
    args = parser.parse_args()
    report([p.resolve() for p in args.runs], args.out)
