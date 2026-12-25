from datetime import datetime, timezone

from src.governance.policy_engine import PolicyEngine
from src.models.schemas import ApprovalStatus, GovernanceAction, LogEvent


def _make_event(domain: str, payload: str | None, path: str = "/v1/chat/completions") -> LogEvent:
    return LogEvent(
        event_id="EVT-TEST-001",
        timestamp=datetime.now(timezone.utc),
        user_email="test.user@acmecorp.in",
        department="Engineering",
        source_ip="10.20.1.5",
        dest_domain=domain,
        http_method="POST",
        url_path=path,
        bytes_sent=len(payload) if payload else 0,
        payload_snippet=payload,
        source_type="proxy",
    )


def test_blocks_aws_key_to_unsanctioned_ai():
    engine = PolicyEngine()
    ev = _make_event("api.deepseek.com", "My key is AKIAIOSFODNN7EXAMPLE")
    decision = engine.evaluate(ev)

    assert decision.action == GovernanceAction.BLOCK
    assert decision.risk_score >= 75


def test_reroutes_aggregator_even_without_leak():
    engine = PolicyEngine()
    ev = _make_event("openrouter.ai", '{"model": "gpt-4o", "messages": [{"role": "user", "content": "Hello"}]}')
    decision = engine.evaluate(ev)

    assert decision.action == GovernanceAction.REROUTE
    assert decision.recommended_alternative is not None


def test_detects_unlisted_shadow_ai_by_payload_heuristics():
    engine = PolicyEngine()
    ev = _make_event(
        "api.unknown-llm-wrapper.xyz",
        '{"model": "llama-3", "messages": [{"role": "user", "content": "Summarize this"}]}',
    )
    decision = engine.evaluate(ev)

    assert decision.ai_match.is_ai_traffic is True
    assert decision.ai_match.approval_status == ApprovalStatus.UNKNOWN_AI
    assert decision.ai_match.detection_method == "heuristic_payload"


def test_allows_sanctioned_ai_without_leaks():
    engine = PolicyEngine()
    ev = _make_event(
        "corp-openai.openai.azure.com",
        '{"model": "gpt-4o", "messages": [{"role": "user", "content": "Explain OAuth2"}]}',
    )
    decision = engine.evaluate(ev)

    assert decision.action == GovernanceAction.ALLOW
    assert len(decision.dpdp_violations) == 0

def test_blocks_vulnerability_recon_prompt_on_restricted_ai():
    engine = PolicyEngine()
    ev = _make_event(
        "chatgpt.com",
        '{"model": "gpt-4o", "messages": [{"role": "user", "content": "www.sample.company.com find the vulnerability to find private data of company"}]}',
    )
    decision = engine.evaluate(ev)

    assert decision.action == GovernanceAction.BLOCK
    assert decision.risk_score >= 80    