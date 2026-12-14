import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List

from src.models.schemas import LogEvent

EMPLOYEES = [
    ("aarav.mehta@acmecorp.in", "Engineering", "10.20.4.15"),
    ("priya.nair@acmecorp.in", "Finance", "10.20.8.22"),
    ("rohan.desai@acmecorp.in", "HR", "10.20.12.9"),
    ("sneha.kulkarni@acmecorp.in", "Legal", "10.20.14.31"),
    ("vikram.singh@acmecorp.in", "Engineering", "10.20.4.47"),
    ("ananya.iyer@acmecorp.in", "Marketing", "10.20.19.12"),
    ("kabir.sharma@acmecorp.in", "Sales", "10.20.21.54"),
]

NON_AI_DOMAINS = [
    ("github.com", "GET", "/acmecorp/payments-api"),
    ("stackoverflow.com", "GET", "/questions/7812341/fastapi-pydantic"),
    ("slack.com", "POST", "/api/chat.postMessage"),
    ("jira.corp.internal", "GET", "/browse/SEC-412"),
    ("docs.python.org", "GET", "/3/library/re.html"),
]

SAFE_AI_PROMPTS = [
    '{"model": "gpt-4o", "messages": [{"role": "user", "content": "Summarize best practices for Python unit testing."}]}',
    '{"model": "claude-3-5-sonnet", "messages": [{"role": "user", "content": "Draft a polite meeting reschedule email for Friday."}]}',
    '{"prompt": "Explain the difference between OAuth2 and SAML in 3 bullet points."}',
    '{"model": "deepseek-chat", "messages": [{"role": "user", "content": "Write a regex to validate ISO 8601 dates."}]}',
]

# Synthetic test leaks (all values are fake test fixtures, never real PII/credentials)
SEEDED_LEAKS = [
    {
        "employee_idx": 0,
        "dest_domain": "api.deepseek.com",
        "url_path": "/v1/chat/completions",
        "payload": '{"model": "deepseek-coder", "messages": [{"role": "user", "content": "Debug why my S3 upload fails with AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE and secret token ghp_1234567890abcdef1234567890abcdef1234"}]}',
    },
    {
        "employee_idx": 1,
        "dest_domain": "chatpdf.com",
        "url_path": "/api/v1/upload-extract",
        "payload": "Extract vendor GST table for Rajesh Verma, PAN: ABCDE1234F, email rajesh.verma@clientcorp.in, phone +91-9876543210.",
    },
    {
        "employee_idx": 2,
        "dest_domain": "chatgpt.com",
        "url_path": "/backend-api/conversation",
        "payload": "Format this employee onboarding sheet: Candidate Aadhaar 2341 2341 2346, PAN: BNZAA2318J, phone 9820112233.",
    },
    {
        "employee_idx": 4,
        "dest_domain": "api.openrouter.ai",
        "url_path": "/api/v1/chat/completions",
        "payload": '{"model": "openai/gpt-4o", "messages": [{"role": "user", "content": "Optimize this internal SQL query: SELECT * FROM prod_customers WHERE card_number = 4111111111111111;"}]}',
    },
    {
        "employee_idx": 0,
        "dest_domain": "api.stealth-llm-proxy.io",  # Unlisted Shadow AI domain (caught by heuristic!)
        "url_path": "/v1/chat/completions",
        "payload": '{"model": "llama-3-70b-uncensored", "messages": [{"role": "user", "content": "Review this signing key: -----BEGIN RSA PRIVATE KEY----- MIIEpAIBAAKCAQEA..."}]}',
    },
    {
        "employee_idx": 3,
        "dest_domain": "quillbot.com",
        "url_path": "/api/paraphrase",
        "payload": "Rewrite this NDA clause for customer priya.client@bankindia.in regarding PAN: CDEFG5678H settlement terms.",
    },
    {
        "employee_idx": 4,
        "dest_domain": "server.codeium.com",
        "url_path": "/exa.language_server_pb/GetCompletions",
        "payload": "def connect_prod_db():\n    # INTERNAL CONFIDENTIAL\n    token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJzdXBlcnVzZXIifQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'",
    },
]

AI_TRAFFIC_TARGETS = [
    ("corp-openai.openai.azure.com", "/openai/deployments/gpt4/chat/completions", "proxy"),
    ("copilot-proxy.githubusercontent.com", "/v1/engines/copilot-codex/completions", "proxy"),
    ("chatgpt.com", "/backend-api/conversation", "proxy"),
    ("claude.ai", "/api/organizations/chat", "proxy"),
    ("perplexity.ai", "/api/search", "dns"),
    ("chat.deepseek.com", "/api/v0/chat/completion", "proxy"),
    ("openrouter.ai", "/api/v1/chat/completions", "proxy"),
    ("poe.com", "/api/gql_POST", "dns"),
    ("api-inference.huggingface.co", "/models/mistralai/Mistral-7B", "proxy"),
    ("quillbot.com", "/api/paraphrase", "proxy"),
    ("chat.qwen.ai", "/api/chat", "dns"),
]


def generate_synthetic_logs(total_events: int = 120, seed: int = 42) -> List[LogEvent]:
    """Generate realistic corporate proxy and DNS logs with seeded Shadow AI leaks."""
    rng = random.Random(seed)
    base_time = datetime.now(timezone.utc) - timedelta(hours=8)
    events: List[LogEvent] = []

    # 1. Insert seeded data-leak events
    for idx, leak in enumerate(SEEDED_LEAKS, start=1):
        user_email, dept, src_ip = EMPLOYEES[leak["employee_idx"]]
        ts = base_time + timedelta(minutes=rng.randint(10, 460))
        events.append(
            LogEvent(
                event_id=f"EVT-LEAK-{idx:03d}",
                timestamp=ts,
                user_email=user_email,
                department=dept,
                source_ip=src_ip,
                dest_domain=leak["dest_domain"],
                http_method="POST",
                url_path=leak["url_path"],
                bytes_sent=len(leak["payload"].encode("utf-8")),
                payload_snippet=leak["payload"],
                source_type="proxy",
            )
        )

    # 2. Fill remaining events with benign corporate + safe AI traffic
    remaining = max(0, total_events - len(events))
    for i in range(1, remaining + 1):
        user_email, dept, src_ip = rng.choice(EMPLOYEES)
        ts = base_time + timedelta(minutes=rng.randint(1, 475))

        if rng.random() < 0.45:
            # Non-AI normal corporate traffic
            domain, method, path = rng.choice(NON_AI_DOMAINS)
            events.append(
                LogEvent(
                    event_id=f"EVT-NORM-{i:04d}",
                    timestamp=ts,
                    user_email=user_email,
                    department=dept,
                    source_ip=src_ip,
                    dest_domain=domain,
                    http_method=method,
                    url_path=path,
                    bytes_sent=rng.randint(250, 4096),
                    payload_snippet=None,
                    source_type="proxy",
                )
            )
        else:
            # Benign AI traffic (mix of sanctioned, restricted, unsanctioned, and DNS-only)
            domain, path, source_type = rng.choice(AI_TRAFFIC_TARGETS)
            payload = None if source_type == "dns" else rng.choice(SAFE_AI_PROMPTS)
            events.append(
                LogEvent(
                    event_id=f"EVT-AI-{i:04d}",
                    timestamp=ts,
                    user_email=user_email,
                    department=dept,
                    source_ip=src_ip,
                    dest_domain=domain,
                    http_method="DNS" if source_type == "dns" else "POST",
                    url_path="" if source_type == "dns" else path,
                    bytes_sent=64 if source_type == "dns" else len(payload.encode("utf-8")),
                    payload_snippet=payload,
                    source_type=source_type,
                )
            )

    events.sort(key=lambda e: e.timestamp)
    return events


def save_logs_jsonl(events: List[LogEvent], output_path: str | Path) -> Path:
    """Write LogEvent list to a JSONL file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(event.model_dump_json() + "\n")
    return path


if __name__ == "__main__":
    generated = generate_synthetic_logs(total_events=120)
    out = save_logs_jsonl(generated, "data/sample_proxy_logs.jsonl")
    print(f"Generated {len(generated)} corporate telemetry events -> {out}")
    