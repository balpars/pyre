"""Copy matching testbed runs into tests/recordings/testbed/ (replayed by pytest without the lab).

Usage: python lab/testbed/record.py <reports.json> <runs-dir>
  reports.json  the output of `pyre testbed run ... --json` (a list of ScenarioReport)
  runs-dir      a run store holding those runs (e.g. the lab's ~/pyre/runs, copied over,
                or the host store after the web imported them)
Only runs that matched their expectation are recorded; raw/ (pcaps) is not copied.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

DEST = Path(__file__).resolve().parents[2] / "tests" / "recordings" / "testbed"


def main(reports_path: str, runs_dir: str) -> int:
    reports = json.loads(Path(reports_path).read_text())
    copied = 0
    for r in reports:
        if not r.get("ok"):
            continue
        src = Path(runs_dir) / r["run_id"]
        dest = DEST / f"{r['app_id']}__{r['scenario_id']}__{r['variant']}"
        if not (src / "observation.json").is_file():
            print(f"missing: {src}", file=sys.stderr)
            continue
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        for name in ("run.json", "observation.json"):
            shutil.copy2(src / name, dest / name)
        copied += 1
    print(f"recorded {copied} run(s) into {DEST}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:3]))
