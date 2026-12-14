import math
import re
from pathlib import Path
from typing import Dict, List, Set
import yaml

from src.models.schemas import DLPFinding, Severity

# Verhoeff tables for genuine Aadhaar checksum verification (reduces false positives)
_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def is_valid_verhoeff(digits: str) -> bool:
    if len(digits) != 12 or not digits.isdigit() or digits[0] in ("0", "1"):
        return False
    checksum = 0
    for idx, ch in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][int(ch)]]
    return checksum == 0


def is_valid_luhn(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    freq = {ch: token.count(ch) for ch in set(token)}
    length = len(token)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def redact_value(value: str, keep_start: int = 3, keep_end: int = 3) -> str:
    clean = value.strip()
    if len(clean) <= keep_start + keep_end + 2:
        return "*" * len(clean)
    return f"{clean[:keep_start]}{'*' * (len(clean) - keep_start - keep_end)}{clean[-keep_end:]}"


class DLPScanner:
    """Detects Indian PII, credentials, source code, and high-entropy secrets with redaction."""

    PATTERNS = {
        "aws_access_key": (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.CRITICAL, "AWS Access Key ID"),
        "github_token": (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b"), Severity.CRITICAL, "GitHub Personal Access Token"),
        "private_key": (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), Severity.CRITICAL, "Private Cryptographic Key"),
        "jwt_token": (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), Severity.HIGH, "JSON Web Token (JWT)"),
        "pan_number": (re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), Severity.HIGH, "Indian PAN Identifier"),
        "email_address": (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), Severity.MEDIUM, "Email Address"),
        "indian_phone": (re.compile(r"(?<!\d)(?:\+91[\-\s]?)?[6-9]\d{9}(?!\d)"), Severity.MEDIUM, "Indian Mobile Number"),
        "internal_source_code": (
            re.compile(r"(?:INTERNAL CONFIDENTIAL|SELECT\s+\*\s+FROM\s+\w+|def\s+\w+\s*\([^)]*\):)", re.IGNORECASE),
            Severity.HIGH,
            "Proprietary Source Code or SQL Query",
        ),
    }

    AADHAAR_CANDIDATE = re.compile(r"(?<!\d)[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}(?!\d)")
    CARD_CANDIDATE = re.compile(r"(?<!\d)(?:\d[\s\-]?){13,19}(?!\d)")
    ENTROPY_TOKEN = re.compile(r"\b[A-Za-z0-9_\-/+=]{28,}\b")

    def __init__(self, policies_path: str | Path = "config/policies.yaml") -> None:
        raw = yaml.safe_load(Path(policies_path).read_text(encoding="utf-8"))
        self.weights: Dict[str, int] = raw.get("scoring", {}).get("data_sensitivity_weights", {})
        self.dpdp_types: Set[str] = set(raw.get("dpdp_compliance_rules", {}).get("personal_data_types", []))

    def _make_finding(self, ftype: str, raw_val: str, severity: Severity, detail: str) -> DLPFinding:
        return DLPFinding(
            finding_type=ftype,
            redacted_value=redact_value(raw_val),
            severity=severity,
            weight=int(self.weights.get(ftype, 20)),
            dpdp_relevant=ftype in self.dpdp_types,
            detail=detail,
        )

    def scan(self, payload: str | None) -> List[DLPFinding]:
        """Inspect request payload text and return deduplicated, redacted DLP findings."""
        if not payload:
            return []

        findings: List[DLPFinding] = []
        matched_spans: Set[str] = set()

        # 1. Standard regex detectors
        for ftype, (pattern, severity, detail) in self.PATTERNS.items():
            for match in pattern.finditer(payload):
                raw_val = match.group(0)
                if raw_val not in matched_spans:
                    matched_spans.add(raw_val)
                    findings.append(self._make_finding(ftype, raw_val, severity, detail))

        # 2. Verhoeff-validated Aadhaar
        for match in self.AADHAAR_CANDIDATE.finditer(payload):
            raw_val = match.group(0)
            digits = re.sub(r"\D", "", raw_val)
            if is_valid_verhoeff(digits) and digits not in matched_spans:
                matched_spans.add(digits)
                findings.append(
                    self._make_finding("aadhaar_number", raw_val, Severity.CRITICAL, "Indian Aadhaar Number (Verhoeff verified)")
                )

        # 3. Luhn-validated Credit Card
        for match in self.CARD_CANDIDATE.finditer(payload):
            raw_val = match.group(0)
            digits = re.sub(r"\D", "", raw_val)
            if is_valid_luhn(digits) and digits not in matched_spans:
                matched_spans.add(digits)
                findings.append(
                    self._make_finding("credit_card", raw_val, Severity.CRITICAL, "Payment Card Number (Luhn verified)")
                )

        # 4. High-entropy unknown secret fallback
        for match in self.ENTROPY_TOKEN.finditer(payload):
            token = match.group(0)
            if token in matched_spans or any(token in s or s in token for s in matched_spans):
                continue
            if shannon_entropy(token) >= 4.4:
                matched_spans.add(token)
                findings.append(
                    self._make_finding("high_entropy_secret", token, Severity.HIGH, "High-entropy API secret candidate")
                )

        return findings
    