import csv
import io
import json
from pathlib import Path
from typing import List
from urllib.parse import urlparse

from src.models.schemas import LogEvent


def normalize_domain(raw_domain: str) -> str:
    """Extract and lowercase the hostname from a domain or full URL."""
    cleaned = raw_domain.strip().lower()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        cleaned = parsed.hostname or cleaned
    else:
        cleaned = cleaned.split("/")[0].split(":")[0]
    return cleaned.rstrip(".")


def _row_to_log_event(row: dict) -> LogEvent:
    """Normalize raw dict fields and validate as a LogEvent."""
    normalized = dict(row)
    if "dest_domain" in normalized and normalized["dest_domain"]:
        normalized["dest_domain"] = normalize_domain(str(normalized["dest_domain"]))
    if normalized.get("payload_snippet") in ("", "null", "None"):
        normalized["payload_snippet"] = None
    if "bytes_sent" in normalized and normalized["bytes_sent"] not in (None, ""):
        normalized["bytes_sent"] = int(normalized["bytes_sent"])
    return LogEvent(**normalized)


def parse_jsonl_text(content: str) -> List[LogEvent]:
    """Parse newline-delimited JSON (JSONL) proxy/DNS logs."""
    events: List[LogEvent] = []
    for line_num, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
            events.append(_row_to_log_event(row))
        except Exception as exc:
            raise ValueError(f"Invalid JSONL record on line {line_num}: {exc}") from exc
    return events


def parse_csv_text(content: str) -> List[LogEvent]:
    """Parse CSV proxy/DNS logs into validated LogEvent instances."""
    events: List[LogEvent] = []
    reader = csv.DictReader(io.StringIO(content))
    for row_num, row in enumerate(reader, start=2):
        try:
            events.append(_row_to_log_event(row))
        except Exception as exc:
            raise ValueError(f"Invalid CSV record on line {row_num}: {exc}") from exc
    return events


def load_logs_from_file(file_path: str | Path) -> List[LogEvent]:
    """Load and validate logs from a .jsonl, .json, or .csv file."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    content = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()

    if suffix in (".jsonl", ".ndjson"):
        return parse_jsonl_text(content)
    if suffix == ".csv":
        return parse_csv_text(content)
    if suffix == ".json":
        data = json.loads(content)
        if not isinstance(data, list):
            raise ValueError("JSON log file must contain a list of log objects.")
        return [_row_to_log_event(item) for item in data]

    raise ValueError(f"Unsupported log format '{suffix}'. Use .jsonl, .json, or .csv.")
