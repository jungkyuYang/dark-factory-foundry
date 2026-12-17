"""Restart durability probe for a disposable Stage 4 container.

  python restart.py --base-url URL --container NAME          # seed, kill+start, verify
  python restart.py --base-url URL seed --state FILE         # then restart it yourself
  python restart.py --base-url URL verify --state FILE

The seed builds a Stage 4 history using every new request (amendments, a withdrawal, a late
scan, a late exploit flag, acceptances, a refusal, a plan, a token rotation) and keeps the
keyed replies. Verify checks that every reply replays exactly and that records, every past
day and what was known agree with the reference model, then keeps using the service.
The state file is a pickle of test data only; keep it outside the repository.
"""
import argparse
import itertools
import os
import pickle
import subprocess
import sys
import tempfile

from contract import report, take_base_url
import test_transfer


def probe():
    case = test_transfer.Roundtrip("test_export_import_roundtrip")
    case.setUp()
    return case


def restart(container, case):
    for action in ("kill", "start"):
        subprocess.run(["docker", action, "--", container], timeout=60, check=True,
                       capture_output=True)
    if not case.wait_healthy(case.client):
        raise SystemExit("no healthy response within 60 s after restart")


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", nargs="?", choices=("seed", "verify", "both"), default="both")
    parser.add_argument("--container", default=os.getenv("RESTART_CONTAINER"))
    parser.add_argument("--state", default=os.path.join(tempfile.gettempdir(),
                                                        "exposure-stage4-restart.pickle"))
    args = parser.parse_args(take_base_url(argv))
    if args.phase == "both" and not args.container:
        parser.error("both needs --container (or RESTART_CONTAINER)")
    if args.phase in ("seed", "both"):
        case = probe()
        kept = case.prepare()
        with open(args.state, "wb") as f:
            pickle.dump(dict(kept=kept, model=case.m, records=case.records,
                             scanner=case.scanner, ticks=next(case.ticks)), f)
        print("seed passed:", args.state)
        if args.phase == "seed":
            return
        restart(args.container, case)
    case = test_transfer.Roundtrip("test_export_import_roundtrip")
    case.base = os.environ["BASE_URL"].rstrip("/")
    case.client = case.open_client(case.base)
    with open(args.state, "rb") as f:
        saved = pickle.load(f)
    case.m, case.records, case.scanner = saved["model"], saved["records"], saved["scanner"]
    case.config = case.m.config
    case.ticks = itertools.count(saved["ticks"] + 1)
    try:
        case.check(saved["kept"])
    finally:
        case.client.close()
    print("verify passed")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    finally:
        report()
