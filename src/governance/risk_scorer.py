from pathlib import Path
from typing import List, Tuple
import yaml

from src.models.schemas import (
    AIToolMatch,
    ApprovalStatus,
    DLPFinding,
    Severity,
)


class RiskScorer:
    """Computes an explainable 0-100 risk score and maps DPDP Act 2023 obligations."""

    def __init__(self, policies_path: str | Path = "config/policies.yaml") -> None:
        raw = yaml.safe_load(Path(policies_path).read_text(encoding="utf-8"))
        scoring_cfg = raw.get("scoring", {})
        self.max_score: int = int(scoring_cfg.get("max_score", 100))
        self.trains_penalty: int = int(scoring_cfg.get("trains_on_data_penalty", 10))
        self.cross_border_penalty: int = int(scoring_cfg.get("dpdp_cross_border_penalty", 15))
        self.obligations: dict = raw.get("dpdp_compliance_rules", {}).get("obligations", {})

    @staticmethod
    def _score_to_severity(score: int) -> Severity:
        if score >= 80:
            return Severity.CRITICAL
        if score >= 55:
            return Severity.HIGH
        if score >= 25:
            return Severity.MEDIUM
        return Severity.LOW

    def score(
        self, ai_match: AIToolMatch, dlp_findings: List[DLPFinding]
    ) -> Tuple[int, Severity, List[str], List[str]]:
        """Return (risk_score, severity, dpdp_violations, reasoning)."""
        if not ai_match.is_ai_traffic:
            return 0, Severity.LOW, [], ["Non-AI corporate traffic."]

        total = ai_match.base_risk
        reasons: List[str] = [
            f"Tool '{ai_match.tool_name}' ({ai_match.approval_status.value}) carries base risk {ai_match.base_risk}."
        ]
        dpdp_violations: List[str] = []

        if ai_match.trains_on_user_data and ai_match.approval_status != ApprovalStatus.SANCTIONED:
            total += self.trains_penalty
            reasons.append(f"+{self.trains_penalty} because provider may train on user prompts.")

        if dlp_findings:
            # Cap cumulative DLP weight contribution at 60 so base + DLP scales cleanly
            dlp_sum = min(60, sum(f.weight for f in dlp_findings))
            total += dlp_sum
            finding_names = ", ".join(sorted({f.finding_type for f in dlp_findings}))
            reasons.append(f"+{dlp_sum} for sensitive data detected ({finding_names}).")

            has_dpdp_pii = any(f.dpdp_relevant for f in dlp_findings)
            if has_dpdp_pii and ai_match.approval_status != ApprovalStatus.SANCTIONED:
                if "unauthorized_transfer" in self.obligations:
                    dpdp_violations.append(self.obligations["unauthorized_transfer"])
                if "purpose_limitation" in self.obligations:
                    dpdp_violations.append(self.obligations["purpose_limitation"])

                if "India" not in ai_match.jurisdiction:
                    total += self.cross_border_penalty
                    reasons.append(
                        f"+{self.cross_border_penalty} for unreviewed cross-border personal data transfer ({ai_match.jurisdiction})."
                    )
                    if "cross_border" in self.obligations:
                        dpdp_violations.append(self.obligations["cross_border"])

        final_score = min(self.max_score, max(0, total))
        severity = self._score_to_severity(final_score)
        return final_score, severity, dpdp_violations, reasons

    