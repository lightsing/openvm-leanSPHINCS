#!/usr/bin/env python3
"""Destroy one Vast instance at a UTC deadline and verify its absence."""

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
import time


def utc_now():
    return datetime.now(timezone.utc)


def positive_int(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def utc_deadline(value):
    try:
        deadline = datetime.fromisoformat(value.removesuffix("Z") + ("+00:00" if value.endswith("Z") else ""))
    except ValueError as error:
        raise argparse.ArgumentTypeError("use an ISO 8601 UTC timestamp") from error
    if deadline.utcoffset() != timedelta(0):
        raise argparse.ArgumentTypeError("include Z or +00:00")
    return deadline


def call(cli, args, timeout, log):
    # Report outcomes only. CLI diagnostics and instance data may contain
    # credentials, so neither raw stdout nor stderr goes into receipts.
    try:
        result = subprocess.run(
            [cli, "--raw", *args], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        log("cli_error", action=args[0], error=type(error).__name__)
        return None
    log("cli_exit", action=args[0], exit_code=result.returncode)
    return result.stdout if result.returncode == 0 else None


def instance_present(cli, instance_id, timeout, log):
    output = call(cli, ["show", "instances"], timeout, log)
    if output is None:
        return None
    try:
        rows = json.loads(output)
        if not isinstance(rows, list) or any(
            not isinstance(row, dict) or type(row.get("id")) is not int or row["id"] <= 0
            for row in rows
        ):
            raise ValueError("invalid instance list")
    except (ValueError, UnicodeError):
        log("invalid_instance_list")
        return None
    present = any(row["id"] == instance_id for row in rows)
    log("instance_state", present=present)
    return present


def watch(args, cli, receipts):
    now = utc_now()
    deadline = args.deadline_utc or now + timedelta(seconds=args.max_seconds)
    cutoff = time.monotonic() + max(0.0, (deadline - now).total_seconds())
    with (receipts / "events.jsonl").open("x", buffering=1) as events:
        def log(event, **fields):
            record = {"utc": utc_now().isoformat(), "instance_id": args.instance_id,
                      "event": event, **fields}
            events.write(json.dumps(record) + "\n")

        def finish(reason):
            log("absence_verified", reason=reason)
            with (receipts / "completed.json").open("x") as receipt:
                json.dump({"instance_id": args.instance_id, "deadline_utc": deadline.isoformat(),
                           "confirmed_absent_utc": utc_now().isoformat(), "reason": reason}, receipt)
                receipt.write("\n")

        def remaining():
            return min(cutoff - time.monotonic(), (deadline - utc_now()).total_seconds())

        log("started", deadline_utc=deadline.isoformat(), poll_seconds=args.poll_seconds,
            cli_timeout_seconds=args.cli_timeout_seconds, retry_seconds=args.retry_seconds)
        while (left := remaining()) > 0:
            present = instance_present(cli, args.instance_id, min(left, args.cli_timeout_seconds), log)
            if present is False:
                finish("absent_before_destroy")
                return
            time.sleep(max(0, min(remaining(), args.poll_seconds)))

        log("deadline_reached")
        while True:
            # Only the explicit instance ID can ever reach the destroy command.
            call(cli, ["destroy", "instance", str(args.instance_id), "--yes"],
                 args.cli_timeout_seconds, log)
            if instance_present(cli, args.instance_id, args.cli_timeout_seconds, log) is False:
                finish("absent_after_destroy_attempt")
                return
            log("retry_pending")
            time.sleep(args.retry_seconds)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance-id", required=True, type=positive_int)
    timing = parser.add_mutually_exclusive_group(required=True)
    timing.add_argument("--deadline-utc", type=utc_deadline)
    timing.add_argument("--max-seconds", type=positive_int)
    parser.add_argument("--receipts", required=True, type=Path, help="new receipt directory")
    parser.add_argument("--vastai", default="vastai", help="Vast CLI executable or PATH name")
    parser.add_argument("--poll-seconds", default=60, type=positive_int)
    parser.add_argument("--cli-timeout-seconds", default=30, type=positive_int)
    parser.add_argument("--retry-seconds", default=15, type=positive_int)
    args = parser.parse_args()
    cli = shutil.which(args.vastai)
    if cli is None:
        parser.error("Vast CLI executable unavailable")
    receipts = args.receipts.resolve()
    receipts.mkdir(parents=True, exist_ok=False)
    watch(args, str(Path(cli).absolute()), receipts)


if __name__ == "__main__":
    main()
