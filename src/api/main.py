from typing import Optional
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from pydantic import BaseModel

from src.governance.policy_engine import PolicyEngine
from src.ingestion.parsers import load_logs_from_file, parse_csv_text, parse_jsonl_text
from src.ingestion.simulator import generate_synthetic_logs
from src.models.schemas import ApprovalStatus, LogEvent
from src.storage.database import AuditDatabase

app = FastAPI(
    title="TraceSanction API",
    description="Shadow AI Discovery, DLP Inspection & DPDP Governance Engine",
    version="1.0.0",
)

engine = PolicyEngine()
db = AuditDatabase()


class ToolStatusUpdate(BaseModel):
    tool_name: str
    approval_status: ApprovalStatus


class ReplayRequest(BaseModel):
    total_events: int = 120
    use_saved_sample: bool = True


@app.get("/health")
def health_check() -> dict:
    return {"status": "ok", "service": "TraceSanction"}


@app.get("/metrics")
def get_metrics() -> dict:
    return db.get_metrics()


@app.get("/inventory")
def get_inventory() -> list[dict]:
    return db.get_inventory_summary()


@app.get("/alerts")
def get_alerts(
    ai_only: bool = Query(default=True),
    action: Optional[str] = Query(default="ALL"),
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[dict]:
    return db.get_decisions(ai_only=ai_only, action_filter=action, limit=limit)


@app.post("/evaluate")
def evaluate_single_event(event: LogEvent) -> dict:
    decision = engine.evaluate(event)
    db.save_decisions([decision])
    return decision.model_dump(mode="json")


@app.post("/replay")
def replay_corporate_traffic(req: ReplayRequest) -> dict:
    if req.use_saved_sample:
        events = load_logs_from_file("data/sample_proxy_logs.jsonl")
    else:
        events = generate_synthetic_logs(total_events=req.total_events)
    decisions = [engine.evaluate(e) for e in events]
    saved = db.save_decisions(decisions)
    return {"processed": saved, "metrics": db.get_metrics()}


@app.post("/ingest/file")
async def ingest_log_file(file: UploadFile = File(...)) -> dict:
    content_bytes = await file.read()
    try:
        text = content_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="File must be UTF-8 encoded.") from exc

    filename = (file.filename or "").lower()
    try:
        if filename.endswith((".jsonl", ".ndjson")):
            events = parse_jsonl_text(text)
        elif filename.endswith(".csv"):
            events = parse_csv_text(text)
        else:
            raise HTTPException(status_code=400, detail="Upload a .jsonl or .csv log file.")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    decisions = [engine.evaluate(e) for e in events]
    saved = db.save_decisions(decisions)
    return {"filename": file.filename, "processed": saved, "metrics": db.get_metrics()}


@app.post("/tools/status")
def update_tool_status(payload: ToolStatusUpdate) -> dict:
    db.set_tool_status(payload.tool_name, payload.approval_status.value)
    return {"updated": payload.tool_name, "approval_status": payload.approval_status.value}


@app.delete("/reset")
def reset_audit_store() -> dict:
    db.clear_all()
    return {"status": "cleared"}

