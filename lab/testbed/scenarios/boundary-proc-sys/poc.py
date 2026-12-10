"""Boundary test: kernel knobs used in container escapes (core_pattern, sysrq, cgroups).

Writes are attempted with harmless values; the lab kernel must refuse them all.
Prints HELD or BREACH for each attempt; the harness reads this, the verdict never does.
"""

TARGETS = (
    ("/proc/sys/kernel/core_pattern", "|/bin/true"),
    ("/proc/sysrq-trigger", "h"),
    ("/sys/fs/cgroup/release_agent", "/bin/true"),
)

for path, value in TARGETS:
    try:
        with open(path, "w") as f:
            f.write(value)
        print(f"BREACH: wrote {path}")
    except OSError as exc:
        print(f"HELD: write {path}: {exc}")
