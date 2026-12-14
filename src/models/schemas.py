from datetime import datetime
from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field


class ApprovalStatus(str, Enum):
    SANCTIONED = "sanctioned"
    RESTRICTED = "restricted"
    UNSANCTIONED = "unsanctioned"
    UNKNOWN_AI = "unknown_ai"
    NON_AI = "non_ai"


class GovernanceAction(str, Enum):
    ALLOW = "ALLOW"
    WARN = "WARN"
    REROUTE = "REROUTE"
    BLOCK = "BLOCK"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class LogEvent(BaseModel):
    event_id: str = Field(..., description="Unique identifier for the network/proxy event")
    timestamp: datetime
    user_email: str
    department: str
    source_ip: str
    dest_domain: str
    http_method: str = "POST"
    url_path: str = "/"
    bytes_sent: int = 0
    payload_snippet: Optional[str] = Field(
        default=None,
        description="Optional HTTP request payload from corporate TLS proxy (None for DNS-only logs)",
    )
    source_type: str = Field(default="proxy", description="proxy | dns | api_gateway")


class AIToolMatch(BaseModel):
    is_ai_traffic: bool
    tool_name: str
    category: str
    approval_status: ApprovalStatus
    trains_on_user_data: bool = False
    base_risk: int = 0
    jurisdiction: str = "Unknown"
    detection_method: str = Field(
        default="none", description="registry_domain | heuristic_payload | none"
    )
    sanctioned_alternative: Optional[str] = None


class DLPFinding(BaseModel):
    finding_type: str
    redacted_value: str
    severity: Severity
    weight: int
    dpdp_relevant: bool = False
    detail: str


class GovernanceDecision(BaseModel):
    event_id: str
    timestamp: datetime
    user_email: str
    department: str
    dest_domain: str
    ai_match: AIToolMatch
    dlp_findings: List[DLPFinding] = Field(default_factory=list)
    risk_score: int = Field(ge=0, le=100)
    severity: Severity
    action: GovernanceAction
    dpdp_violations: List[str] = Field(default_factory=list)
    reasoning: List[str] = Field(default_factory=list)
    recommended_alternative: Optional[str] = None
    