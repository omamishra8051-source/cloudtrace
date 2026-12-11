"""Local CloudTrace HTTP API for the interactive demo."""

from __future__ import annotations

import json
import shutil
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime, timedelta
from pathlib import Path
from threading import Lock
from typing import Any, Literal

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from cloudtrace.generator import LogGenerator, write_run
from cloudtrace.loss import drop_fraction, silent_interval, write_degraded_run
from cloudtrace.pipeline import run_pipeline
from cloudtrace.gap_analysis import load_events
from cloudtrace.report import write_report

ROOT = Path(__file__).resolve().parents[2]
RUNS_DIR = ROOT / "data" / "web_runs"
KEYS_DIR = ROOT / "data" / "keys"
RUNS_DIR.mkdir(parents=True, exist_ok=True)

executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="cloudtrace")
_registry: dict[str, dict[str, Any]] = {}
_futures: dict[str, Future[Any]] = {}
_lock = Lock()


class RunRequest(BaseModel):
    input_mode: Literal["generated"] = "generated"
    seed: int = Field(42, ge=0)
    background_events: int = Field(300, ge=0, le=10_000)
    loss_fraction: float = Field(0.0, ge=0.0, le=1.0)
    loss_source: str | None = None
    loss_mode: Literal["random", "silent"] = "random"
    loss_minutes: float = Field(20.0, gt=0, le=240)
    loss_seed: int = Field(1, ge=0)


class BatchRequest(BaseModel):
    start_seed: int = Field(1, ge=0)
    seed_count: int = Field(5, ge=1, le=100)
    repetitions: int = Field(1, ge=1, le=20)
    loss_levels: list[float] = Field(default_factory=lambda: [0.0, 0.25])
    loss_source: str | None = "cloudtrail"


app = FastAPI(title="CloudTrace Local API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _set_status(run_id: str, **updates: Any) -> None:
    with _lock:
        _registry.setdefault(run_id, {}).update(updates)


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _public_result(run_id: str) -> dict[str, Any]:
    record = dict(_registry[run_id])
    run_dir = Path(record.get("run_dir", "")) if record.get("run_dir") else None
    if record.get("status") == "completed" and record.get("kind") == "single" and run_dir:
        reconstruction = _read_json(run_dir / "reconstruction.json")
        gaps = _read_json(run_dir / "gap_report.json")
        integrity = _read_json(run_dir / "integrity_report.json")
        pipeline = _read_json(run_dir / "pipeline_manifest.json")
        record["result"] = {
            "pipeline": pipeline,
            "integrity": integrity,
            "gaps": gaps,
            "reconstruction": reconstruction,
        }
    record.pop("run_dir", None)
    return record


def _run_generated(run_id: str, request: RunRequest) -> None:
    try:
        _set_status(run_id, status="running", progress=10, message="Generating logs")
        base_dir = RUNS_DIR / run_id / "source"
        events, truth = LogGenerator(seed=request.seed, background_events=request.background_events).generate()
        write_run(base_dir, events, truth)
        analysis_events = events
        analysis_dir = base_dir
        loss_record = None
        if request.loss_fraction > 0 or request.loss_mode == "silent":
            _set_status(run_id, progress=35, message="Applying evidence loss")
            if request.loss_mode == "silent":
                start = datetime.fromisoformat(truth.logging_stopped_at)
                end = start + timedelta(minutes=request.loss_minutes)
                analysis_events, loss_record = silent_interval(events, request.loss_source or "cloudtrail", start, end)
            else:
                analysis_events, loss_record = drop_fraction(events, request.loss_fraction, request.loss_seed, source=request.loss_source)
            analysis_dir = RUNS_DIR / run_id / "degraded"
            write_degraded_run(analysis_dir, analysis_events, loss_record, base_dir)
        _set_status(run_id, progress=60, message="Running integrity and reconstruction")
        pipeline_dir = RUNS_DIR / run_id / "pipeline"
        result = run_pipeline(analysis_dir / "events.jsonl", pipeline_dir, KEYS_DIR)
        report_path = write_report(pipeline_dir)
        if loss_record:
            (pipeline_dir / "loss_record.json").write_text(json.dumps(asdict(loss_record), indent=2), encoding="utf-8")
        _set_status(run_id, status="completed", progress=100, message="Run completed", run_dir=str(pipeline_dir), report_path=str(report_path), result_summary=asdict(result))
    except Exception as exc:
        _set_status(run_id, status="failed", progress=100, error=str(exc))


def _run_batch(run_id: str, request: BatchRequest) -> None:
    try:
        total = request.seed_count * request.repetitions * len(request.loss_levels)
        rows: list[dict[str, Any]] = []
        from cloudtrace.evaluation import evaluate
        for index in range(total):
            seed_offset = index // (request.repetitions * len(request.loss_levels))
            remainder = index % (request.repetitions * len(request.loss_levels))
            repetition = remainder // len(request.loss_levels)
            loss_index = remainder % len(request.loss_levels)
            seed = request.start_seed + seed_offset
            loss = request.loss_levels[loss_index]
            evaluated = evaluate(seed=seed, loss_fraction=loss, loss_source=request.loss_source, loss_seed=seed * 1000 + repetition)
            rows.extend(asdict(row) for row in evaluated)
            _set_status(run_id, progress=round((index + 1) / total * 100), message=f"Completed {index + 1} of {total} experiment cells")
        run_dir = RUNS_DIR / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        output = run_dir / "batch_results.jsonl"
        with output.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, sort_keys=True) + "\n")
        _set_status(run_id, status="completed", progress=100, message="Batch completed", run_dir=str(run_dir), batch_summary={"rows": len(rows), "experiment_cells": total, "output": str(output)})
    except Exception as exc:
        _set_status(run_id, status="failed", progress=100, error=str(exc))


def _start(kind: str, payload: BaseModel, worker: Any) -> dict[str, Any]:
    run_id = f"web-{uuid.uuid4().hex[:12]}"
    with _lock:
        _registry[run_id] = {"run_id": run_id, "kind": kind, "status": "queued", "progress": 0, "created_at": datetime.now().astimezone().isoformat(), "request": payload.model_dump()}
    _futures[run_id] = executor.submit(worker, run_id, payload)
    return _public_result(run_id)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "cloudtrace-local-api"}


@app.post("/api/runs")
def create_run(request: RunRequest) -> dict[str, Any]:
    return _start("single", request, _run_generated)


@app.post("/api/batches")
def create_batch(request: BatchRequest) -> dict[str, Any]:
    if any(level < 0 or level > 1 for level in request.loss_levels):
        raise HTTPException(status_code=400, detail="loss_levels must be between 0 and 1")
    return _start("batch", request, _run_batch)


@app.post("/api/uploads")
def upload_logs(file: UploadFile = File(...)) -> dict[str, Any]:
    if not file.filename or not file.filename.lower().endswith(".jsonl"):
        raise HTTPException(status_code=400, detail="Upload a .jsonl file")
    run_id = f"web-{uuid.uuid4().hex[:12]}"
    run_dir = RUNS_DIR / run_id / "uploaded"
    run_dir.mkdir(parents=True, exist_ok=True)
    target = run_dir / "events.jsonl"
    with target.open("wb") as handle:
        shutil.copyfileobj(file.file, handle)
    try:
        events = load_events(target)
    except Exception as exc:
        shutil.rmtree(RUNS_DIR / run_id, ignore_errors=True)
        raise HTTPException(status_code=400, detail=f"Invalid JSONL: {exc}") from exc
    _registry[run_id] = {"run_id": run_id, "kind": "uploaded", "status": "queued", "progress": 0, "created_at": datetime.now().astimezone().isoformat(), "request": {"filename": file.filename, "event_count": len(events)}}

    def worker(identifier: str, _: RunRequest) -> None:
        try:
            _set_status(identifier, status="running", progress=50, message="Analyzing uploaded logs")
            pipeline_dir = RUNS_DIR / identifier / "pipeline"
            result = run_pipeline(target, pipeline_dir, KEYS_DIR)
            report_path = write_report(pipeline_dir)
            _set_status(identifier, status="completed", progress=100, message="Upload analyzed", run_dir=str(pipeline_dir), report_path=str(report_path), result_summary=asdict(result))
        except Exception as exc:
            _set_status(identifier, status="failed", progress=100, error=str(exc))

    _futures[run_id] = executor.submit(worker, run_id, RunRequest())
    return _public_result(run_id)


@app.get("/api/runs")
def list_runs() -> list[dict[str, Any]]:
    return [_public_result(run_id) for run_id in reversed(list(_registry))]


@app.get("/api/runs/{run_id}")
def get_run(run_id: str) -> dict[str, Any]:
    if run_id not in _registry:
        raise HTTPException(status_code=404, detail="Run not found")
    return _public_result(run_id)


@app.get("/api/runs/{run_id}/report")
def get_report(run_id: str) -> dict[str, str]:
    if run_id not in _registry or _registry[run_id].get("status") != "completed":
        raise HTTPException(status_code=404, detail="Completed run not found")
    path = Path(_registry[run_id]["run_dir"]) / "incident_report.md"
    return {"run_id": run_id, "markdown": path.read_text(encoding="utf-8")}


def main() -> None:
    import uvicorn
    uvicorn.run("cloudtrace.api:app", host="127.0.0.1", port=8000, reload=False)
