from pathlib import Path
from typing import List
import yaml

from src.detection.ai_classifier import AIClassifier
from src.detection.dlp_scanner import DLPScanner
from src.governance.risk_scorer import RiskScorer
from src.models.schemas import (
    AIToolMatch,
    ApprovalStatus,
    DLPFinding,
    GovernanceAction,
    GovernanceDecision,
    LogEvent,
)


class PolicyEngine:
    """Evaluates AI classification + DLP findings against YAML governance policies."""

    def __init__(
        self,
        registry_path: str | Path = "config/ai_registry.yaml",
        policies_path: str | Path = "config/policies.yaml",
    ) -> None:
        raw = yaml.safe_load(Path(policies_path).read_text(encoding="utf-8"))
        unknown_risk = int(raw.get("scoring", {}).get("unsanctioned_unknown_ai_base_risk", 65))
        self.thresholds = raw.get("thresholds", {})
        self.overrides: List[dict] = raw.get("overrides", [])

        self.classifier = AIClassifier(registry_path=registry_path, unknown_ai_base_risk=unknown_risk)
        self.dlp_scanner = DLPScanner(policies_path=policies_path)
        self.risk_scorer = RiskScorer(policies_path=policies_path)

    def _decide_action(
        self, ai_match: AIToolMatch, dlp_findings: List[DLPFinding], score: int, reasons: List[str]
    ) -> GovernanceAction:
        if not ai_match.is_ai_traffic:
            return GovernanceAction.ALLOW

        finding_types = {f.finding_type for f in dlp_findings}
        is_not_sanctioned = ai_match.approval_status != ApprovalStatus.SANCTIONED

        # 1. Evaluate deterministic YAML overrides first
        for rule in self.overrides:
            if rule.get("require_not_sanctioned") and not is_not_sanctioned:
                continue

            trigger_types = set(rule.get("trigger_finding_types", []))
            trigger_cats = set(rule.get("trigger_categories", []))

            matched_finding = bool(trigger_types and trigger_types.intersection(finding_types))
            matched_cat = bool(trigger_cats and ai_match.category in trigger_cats)

            if matched_finding or matched_cat:
                reasons.append(f"Policy override {rule['id']} triggered: {rule['name']}.")
                return GovernanceAction(rule["action"])

        # 2. Fallback to risk-score thresholds
        if score >= int(self.thresholds.get("block_min_score", 75)):
            reasons.append(f"Score {score} meets/exceeds block threshold.")
            return GovernanceAction.BLOCK
        if score >= int(self.thresholds.get("reroute_min_score", 50)):
            reasons.append(f"Score {score} meets/exceeds reroute threshold.")
            return GovernanceAction.REROUTE
        if score >= int(self.thresholds.get("warn_min_score", 25)):
            reasons.append(f"Score {score} meets/exceeds warn threshold.")
            return GovernanceAction.WARN

        return GovernanceAction.ALLOW

    def evaluate(self, event: LogEvent) -> GovernanceDecision:
        """Run full discovery -> DLP -> risk scoring -> governance decision pipeline."""
        ai_match = self.classifier.classify(event)
        dlp_findings = self.dlp_scanner.scan(event.payload_snippet) if ai_match.is_ai_traffic else []
        score, severity, dpdp_violations, reasons = self.risk_scorer.score(ai_match, dlp_findings)
        action = self._decide_action(ai_match, dlp_findings, score, reasons)

        recommended_alt = (
            ai_match.sanctioned_alternative
            if action in (GovernanceAction.BLOCK, GovernanceAction.REROUTE, GovernanceAction.WARN)
            else None
        )

        return GovernanceDecision(
            event_id=event.event_id,
            timestamp=event.timestamp,
            user_email=event.user_email,
            department=event.department,
            dest_domain=event.dest_domain,
            ai_match=ai_match,
            dlp_findings=dlp_findings,
            risk_score=score,
            severity=severity,
            action=action,
            dpdp_violations=dpdp_violations,
            reasoning=reasons,
            recommended_alternative=recommended_alt,
        )

    