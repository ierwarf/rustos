#!/usr/bin/env python3
"""Summarize accepted diskbench samples in ROOT/COHORT-1, -2 and -3."""

import argparse
from pathlib import Path
from statistics import median


def sample(path):
    rows = {}
    for line in path.read_text().splitlines():
        prefix, workload, *fields = line.split()
        if prefix != "diskbench:" or workload in rows:
            raise ValueError(f"{path}: invalid or duplicate record: {line}")
        rows[workload] = {key: int(value) for key, value in (f.split("=") for f in fields)}
    seq = rows["result"]
    read = rows["random-read"]
    write = rows["random-write"]
    copy = rows["small-copy"]
    if (
        (seq["bytes"], seq["chunk"]) != (16 * 1024**2, 128 * 1024)
        or any((row["ops"], row["block"]) != (512, 4096) for row in (read, write))
        or (copy["files"], copy["bytes"]) != (1024, 1966080)
    ):
        raise ValueError(f"{path}: unexpected workload")
    mib = seq["bytes"] / 1024**2
    return (
        mib * 1e9 / seq["cold_ns"],
        mib * 1e9 / seq["warm_ns"],
        mib * 1e9 / (seq["write_ns"] + seq["fsync_ns"]),
        read["ops"] * 1e9 / read["io_ns"],
        write["ops"] * 1e9 / write["io_ns"],
        write["ops"] * 1e9 / (write["io_ns"] + write["fsync_ns"]),
        read["p99_ns"] / 1e3,
        write["p99_ns"] / 1e3,
        copy["files"] * 1e9 / copy["io_ns"],
        copy["io_ns"] / 1e9,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("cohorts", nargs="+")
    args = parser.parse_args()
    columns = [
        "First read MiB/s", "Repeat read MiB/s", "Seq write+fsync MiB/s",
        "Rand read IOPS", "Rand write IOPS", "Rand write+fsync IOPS",
        "Rand read p99 us", "Rand write p99 us", "Copy files/s", "Copy s",
    ]
    print("\t".join(["Cohort", *columns]))
    for name in args.cohorts:
        samples = [sample(args.root / f"{name}-{i}" / "sample.txt") for i in (1, 2, 3)]
        print("\t".join([name, *(f"{median(column):.2f}" for column in zip(*samples))]))


if __name__ == "__main__":
    main()
