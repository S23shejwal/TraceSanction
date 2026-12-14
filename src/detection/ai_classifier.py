import json
from pathlib import Path
from typing import Dict, List, Optional
import yaml

from src.models.schemas import AIToolMatch, ApprovalStatus, LogEvent

LLM_PATH_HINTS = (
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/embeddings",
    "/api/generate",
    "/api/chat",
    "/backend-api/conversation",
)

LLM_PAYLOAD_KEYS = {"model", "messages", "prompt", "max_tokens", "temperature"}


class AIClassifier:
    """Identifies known AI services from registry and unknown AI APIs via heuristics."""

    def __init__(
        self,
        registry_path: str | Path = "config/ai_registry.yaml",
        unknown_ai_base_risk: int = 65,
    ) -> None:
        raw = yaml.safe_load(Path(registry_path).read_text(encoding="utf-8"))
        self.alternatives: Dict[str, str] = raw.get("sanctioned_alternatives", {})
        self.services: List[dict] = raw.get("services", [])
        self.unknown_ai_base_risk = unknown_ai_base_risk

        # Build fast domain -> service lookup
        self._domain_map: Dict[str, dict] = {}
        for svc in self.services:
            for domain in svc.get("domains", []):
                self._domain_map[domain.lower().strip()] = svc

    def _match_registry_domain(self, domain: str) -> Optional[dict]:
        """Exact or parent-domain match against the curated AI registry."""
        host = domain.lower().strip()
        if host in self._domain_map:
            return self._domain_map[host]
        for reg_domain, svc in self._domain_map.items():
            if host.endswith("." + reg_domain):
                return svc
        return None

    @staticmethod
    def _looks_like_llm_api(event: LogEvent) -> bool:
        """Heuristic detection for unlisted Shadow AI APIs."""
        path = (event.url_path or "").lower()
        path_hit = any(hint in path for hint in LLM_PATH_HINTS)

        payload_hit = False
        if event.payload_snippet:
            try:
                body = json.loads(event.payload_snippet)
                if isinstance(body, dict):
                    matched_keys = LLM_PAYLOAD_KEYS.intersection(body.keys())
                    payload_hit = len(matched_keys) >= 2 or (
                        "prompt" in matched_keys and len(event.payload_snippet) > 25
                    )
            except (json.JSONDecodeError, TypeError):
                pass

        return path_hit or payload_hit

    def classify(self, event: LogEvent) -> AIToolMatch:
        """Classify a network/proxy event as Sanctioned AI, Shadow AI, Unknown AI, or Non-AI."""
        svc = self._match_registry_domain(event.dest_domain)
        if svc:
            alt_key = svc.get("alternative_key", "general_chat")
            status = ApprovalStatus(svc["approval_status"])
            return AIToolMatch(
                is_ai_traffic=True,
                tool_name=svc["name"],
                category=svc["category"],
                approval_status=status,
                trains_on_user_data=bool(svc.get("trains_on_user_data", False)),
                base_risk=int(svc.get("base_risk", 50)),
                jurisdiction=svc.get("jurisdiction", "Unknown"),
                detection_method="registry_domain",
                sanctioned_alternative=None
                if status == ApprovalStatus.SANCTIONED
                else self.alternatives.get(alt_key),
            )

        if self._looks_like_llm_api(event):
            return AIToolMatch(
                is_ai_traffic=True,
                tool_name=f"Unlisted AI Endpoint ({event.dest_domain})",
                category="unknown_llm_api",
                approval_status=ApprovalStatus.UNKNOWN_AI,
                trains_on_user_data=True,
                base_risk=self.unknown_ai_base_risk,
                jurisdiction="Unknown (Unreviewed)",
                detection_method="heuristic_payload",
                sanctioned_alternative=self.alternatives.get("general_chat"),
            )

        return AIToolMatch(
            is_ai_traffic=False,
            tool_name="Non-AI Traffic",
            category="non_ai",
            approval_status=ApprovalStatus.NON_AI,
            base_risk=0,
            detection_method="none",
        )


    