"""One detonation as a step of a web job: run it in the lab, copy the run here, save it."""

from __future__ import annotations

from collections.abc import Sequence

from pydantic import ValidationError

from ..runstore import RunRecord
from ..user_poc import UserPoc
from .jobs import JobIO
from .labclient import CommandResult, Lab
from .services import Local
from .views import lab_error

MAX_TRIES = 10  # detonations of one PoC in one job


class DetonationFailed(Exception):
    def __init__(self, message: str, result: CommandResult) -> None:
        super().__init__(message)
        self.result = result


def detonate_once(
    io: JobIO,
    lab: Lab,
    local: Local,
    cve_id: str,
    *,
    declared: Sequence[str] = (),
    sample: str | None = None,
    user_poc: UserPoc | None = None,
) -> RunRecord:
    """The saved run; `DetonationFailed` says what went wrong."""
    res = lab.detonate(cve_id, io.line, allowed_egress=declared, sample=sample, user_poc=user_poc)
    if not res.ok:
        raise DetonationFailed(lab_error(res), res)
    try:
        rec = RunRecord.model_validate_json(res.stdout)
    except ValidationError as exc:
        raise DetonationFailed(
            "The lab finished but its result could not be read.",
            CommandResult(1, res.stdout, res.stderr),
        ) from exc
    io.line("Copying run artifacts from the lab…")
    exported = lab.export_run(rec.run_id)
    if not exported.ok:
        raise DetonationFailed(
            f"Could not copy the run from the lab: {exported.stderr.strip()[-500:]}",
            CommandResult(1, "", exported.stderr),
        )
    local.import_run(exported.data, rec.run_id)
    io.line(f"Saved run {rec.run_id}")
    return rec
