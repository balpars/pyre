"""Web routes: jobs."""

from __future__ import annotations

import json
from collections.abc import Iterator

from fastapi import FastAPI, Request
from fastapi.responses import Response, StreamingResponse

from ..deps import WebCtx
from ..views import (
    job_or_404,
    job_result,
)


def register(app: FastAPI, w: WebCtx) -> None:
    jobs = w.jobs
    page = w.page

    @app.get("/jobs")
    def jobs_page(request: Request) -> Response:
        return page(request, "jobs.html", {"jobs": jobs.list()})

    @app.get("/jobs/{job_id}")
    def job_page(request: Request, job_id: str) -> Response:
        job = job_or_404(jobs, job_id)
        return page(request, "job.html", {"job": job, **job_result(job)})

    @app.get("/jobs/{job_id}/events")
    def job_events(job_id: str) -> StreamingResponse:
        job = job_or_404(jobs, job_id)

        def stream() -> Iterator[str]:
            for line in jobs.follow(job.id):
                if line is None:
                    yield ": live\n\n"
                else:
                    yield f"data: {json.dumps(line)}\n\n"
            final = jobs.get(job.id) or job
            done = {"status": final.status, "link": final.link, "error": final.error}
            yield f"event: done\ndata: {json.dumps(done)}\n\n"

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"X-Accel-Buffering": "no"},
        )
