from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from agentcage.exporters.sarif import export
from agentcage.models import ScanReport, Source
from agentcage.scan import MAX_BYTES, MAX_FILES, ScanError, scan

app = FastAPI(title="AgentCage", version="0.1.0")


class ScanRequest(BaseModel):
    files: list[Source] | None = Field(default=None, max_length=MAX_FILES)
    url: str | None = Field(default=None, min_length=1, max_length=2048)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/scan")
def scan_request(payload: ScanRequest, format: Literal["json", "sarif"] = Query("json")) -> ScanReport | dict:
    if bool(payload.files) == bool(payload.url):
        raise HTTPException(status_code=422, detail="Provide either a nonempty files list or a public GitHub URL.")
    try:
        if payload.url:
            from agentcage.github_fetcher import GitHubError, fetch

            try:
                sources, warnings = fetch(payload.url)
            except GitHubError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            report = scan(sources, warnings)
        else:
            files = payload.files or []
            if sum(len(source.content.encode("utf-8")) for source in files) > MAX_BYTES:
                raise HTTPException(status_code=413, detail="Input exceeds the 2 MB source limit.")
            report = scan(files)
    except (ScanError, UnicodeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return export(report) if format == "sarif" else report


app.mount("/", StaticFiles(directory=Path(__file__).with_name("static"), html=True), name="static")
