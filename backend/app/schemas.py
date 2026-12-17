from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, field_validator


class DashboardStats(BaseModel):
    websites_checked: int
    downloads_scanned: int
    threats_detected: int
    ai_analyses: int
    protection_status: str


class AIAnalyzeRequest(BaseModel):
    text: str
    category: str = "Other"


class AIAnalyzeResponse(BaseModel):
    submitted_text: str
    category: str
    risk_level: str
    risk_score: int
    warning_indicators: list[str]
    explanation: str
    recommended_actions: list[str]
    analysis_timestamp: datetime
    analysis_method: str
    limitations: list[str]


class AIAnalysisRecordResponse(BaseModel):
    id: int
    category: str
    text_length: int
    risk_level: str
    risk_score: int
    warning_indicators: str
    explanation: str
    analysis_method: str
    created_at: datetime

    model_config = {"from_attributes": True}

class BrowseCheckRequest(BaseModel):
    url: str


class BrowseCheckResponse(BaseModel):
    submitted_url: str
    risk_level: str
    risk_score: int
    reasons: list[str]
    scan_timestamp: datetime
    scan_method: str
    limitations: list[str]


class WebsiteScanResponse(BaseModel):
    id: int
    url: str
    domain: str
    risk_level: str
    scan_status: str
    detected_reason: str | None = None
    created_at: datetime

    model_config = {"from_attributes": True}


class DownloadScanCheckResponse(BaseModel):
    filename: str
    file_type: str
    file_size: int
    sha256: str
    risk_level: str
    risk_score: int
    scan_status: str
    reasons: list[str]
    scan_timestamp: datetime
    scan_method: str
    limitations: list[str]


class DownloadScanResponse(BaseModel):
    id: int
    filename: str
    file_type: str
    file_size: int
    sha256: str | None = None
    scan_status: str
    risk_level: str
    detected_reason: str | None = None
    created_at: datetime

    model_config = {"from_attributes": True}


class ThreatRecordResponse(BaseModel):
    id: int
    threat_type: str
    description: str
    severity: str
    source: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ProtectionAssessmentRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)


class ProtectionAssessmentResponse(BaseModel):
    event_id: int | None = None
    domain: str
    risk_category: str
    decision: str
    evidence_status: str
    detection_source: str | None
    source_verification_time: datetime | None
    explanation: str
    recommended_action: str
    blocking_permitted: bool
    feed_verification_status: str
    recommended_alternatives: list[str] = Field(default_factory=list)
    alternatives_message: str


class ProtectionEventResponse(BaseModel):
    id: int
    domain: str
    event_type: str
    assessment_decision: str
    threat_category: str
    evidence_source: str | None
    evidence_status: str
    explanation: str
    recommended_action: str
    blocking_action: str
    feed_verification_status: str
    source_verified_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class BlockedDomainResponse(BaseModel):
    domain: str
    threat_category: str
    source: str
    evidence_status: str
    verified_at: datetime
    expires_at: datetime


class ThreatFeedStatusResponse(BaseModel):
    source: str
    enabled: bool
    status: str
    last_attempted_at: datetime | None
    last_success_at: datetime | None
    last_error: str | None


class ProtectionStatusResponse(BaseModel):
    protection_status: str
    background_monitoring_status: str
    rule_sync_status: str
    extension_last_seen_at: datetime | None
    blocked_domains_count: int
    uncertain_warnings: int
    piracy_classifications: int
    last_feed_update: datetime | None
    piracy_blocking_enabled: bool
    google_disclosure_acknowledged: bool
    sources: list[ThreatFeedStatusResponse]
    limitations: list[str]


class ProtectionSettingsUpdate(BaseModel):
    google_disclosure_acknowledged: bool | None = None
    piracy_blocking_enabled: bool | None = None


class ProtectionSettingsResponse(BaseModel):
    google_disclosure_acknowledged: bool
    piracy_blocking_enabled: bool
    piracy_blocking_available: bool


class ProtectionHeartbeatRequest(BaseModel):
    extension_version: str = Field(min_length=1, max_length=32)
    rule_count: int = Field(ge=0, le=2000)
    sync_error: str | None = Field(default=None, max_length=500)


class ProtectionRuleStatusUpdate(BaseModel):
    installed: bool


class PiracyCatalogueEntryCreate(BaseModel):
    domain: str = Field(min_length=1, max_length=253)
    source_name: str = Field(min_length=2, max_length=120)
    source_url: str = Field(min_length=8, max_length=2048)
    evidence: str = Field(min_length=30, max_length=4000)
    reviewed_at: datetime


class PiracyCatalogueEntryResponse(BaseModel):
    id: int
    domain: str
    source_name: str
    source_url: str
    evidence: str
    classification_status: str
    reviewed_at: datetime

    model_config = {"from_attributes": True}


class SafeAlternativeResponse(BaseModel):
    category: str
    service_name: str
    domain: str
    reason: str
    source_name: str
    source_url: str
    verified_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("verified_at", mode="before")
    @classmethod
    def verified_at_is_utc(cls, value):
        if isinstance(value, datetime) and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value


class SafeAlternativeSubmission(BaseModel):
    category: str = Field(min_length=1, max_length=80)
    service_name: str = Field(min_length=2, max_length=120)
    domain: str = Field(min_length=3, max_length=253)
    reason: str = Field(min_length=10, max_length=500)
    source_name: str = Field(min_length=2, max_length=120)
    source_url: str = Field(min_length=8, max_length=2048)
    verified_at: datetime

    model_config = ConfigDict(extra="forbid")

    @field_validator("verified_at")
    @classmethod
    def verification_date_requires_timezone(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("The verification date must include a timezone.")
        return value


class SafeAlternativeAdminEntryResponse(SafeAlternativeResponse):
    id: int
    active: bool
    approval_status: str
    reviewer_subject: str | None


class SafeAlternativeProposalResponse(BaseModel):
    id: int
    safe_alternative_id: int | None
    status: str
    category: str
    service_name: str
    domain: str
    reason: str
    source_name: str
    source_url: str
    verified_at: datetime
    proposed_by: str
    proposed_at: datetime
    reviewed_by: str | None
    reviewed_at: datetime | None
    review_note: str | None

    model_config = {"from_attributes": True}

    @field_validator("verified_at", "proposed_at", "reviewed_at", mode="before")
    @classmethod
    def proposal_dates_are_utc(cls, value):
        if isinstance(value, datetime) and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value


class SafeAlternativeAuditLogResponse(BaseModel):
    id: int
    safe_alternative_id: int | None
    proposal_id: int | None
    action: str
    actor_subject: str
    detail: str
    occurred_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("occurred_at", mode="before")
    @classmethod
    def audit_date_is_utc(cls, value):
        if isinstance(value, datetime) and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value


class SafeAlternativeManagementResponse(BaseModel):
    entries: list[SafeAlternativeAdminEntryResponse]
    proposals: list[SafeAlternativeProposalResponse]
    audit_log: list[SafeAlternativeAuditLogResponse]


class SafeAlternativeReviewDecision(BaseModel):
    review_note: str | None = Field(default=None, max_length=1000)

    model_config = ConfigDict(extra="forbid")


class ReviewerIdentityResponse(BaseModel):
    subject: str
