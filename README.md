# TraceSanction — Shadow AI Discovery, DLP & DPDP Governance Engine

**TraceSanction** is a modular security platform that discovers unsanctioned AI usage ("Shadow AI") across corporate proxy and DNS logs, inspects outbound payloads for Indian PII and developer secrets, maps compliance exposure under **India's DPDP Act 2023**, and enforces graduated governance actions (`ALLOW`, `WARN`, `REROUTE`, `BLOCK`).

> Built for **Cyber Kavach Challenge 2026 (Problem E7: Shadow AI Discovery & Governance)**.

---

## Architecture

1. **Ingestion (`src/ingestion/`)**: Parses JSONL, JSON, and CSV proxy/DNS logs into validated Pydantic `LogEvent` models; includes a synthetic corporate telemetry generator with seeded PII and credential leaks.
2. **Two-Stage Discovery (`src/detection/ai_classifier.py`)**: Matches domains against a categorized YAML registry (`sanctioned_enterprise`, `direct_llm`, `aggregator`, `inference_host`, `ai_saas`) and catches unlisted Shadow AI APIs via endpoint/payload heuristics.
3. **DLP & Redaction (`src/detection/dlp_scanner.py`)**: Detects Aadhaar (Verhoeff-validated), PAN, payment cards (Luhn-validated), Indian mobile numbers, emails, AWS/GitHub/JWT/RSA credentials, and high-entropy secrets—storing only redacted values.
4. **Governance & DPDP Scoring (`src/governance/`)**: Computes an explainable `0–100` risk score, maps DPDP Act 2023 obligations (Sec. 6, Sec. 8(5), Sec. 16), and evaluates YAML policy overrides (`POL-001`..`POL-003`).
5. **API & SOC Dashboard (`src/api/`, `dashboard/`)**: FastAPI REST backend backed by SQLite, paired with a Streamlit SOC console for live traffic replay, custom log uploads, tool governance overrides, and live prompt testing.

---

## Quickstart (Windows / Linux)

```bash
# 1. Create virtual environment & install dependencies
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1 | Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt

# 2. Generate sample corporate proxy logs
python -m src.ingestion.simulator

# 3. Run automated unit tests
pytest -v

# 4. Terminal 1 — Start FastAPI backend
uvicorn src.api.main:app --reload

# 5. Terminal 2 — Start Streamlit SOC Dashboard
streamlit run dashboard/app.py
