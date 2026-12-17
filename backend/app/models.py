from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint

from .database import Base


class WebsiteScan(Base):
    __tablename__ = "website_scans"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(String, nullable=False)
    domain = Column(String, nullable=False)
    risk_level = Column(String, nullable=False)
    scan_status = Column(String, nullable=False)
    detected_reason = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class DownloadScan(Base):
    __tablename__ = "download_scans"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String, nullable=False)
    file_type = Column(String, nullable=False)
    file_size = Column(Integer, nullable=False)
    sha256 = Column(String, nullable=True)
    scan_status = Column(String, nullable=False)
    risk_level = Column(String, nullable=False)
    detected_reason = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class AIAnalysisRecord(Base):
    __tablename__ = "ai_analysis_records"

    id = Column(Integer, primary_key=True, index=True)
    category = Column(String, nullable=False)
    text_length = Column(Integer, nullable=False)
    risk_level = Column(String, nullable=False)
    risk_score = Column(Integer, nullable=False)
    warning_indicators = Column(Text, nullable=False)
    explanation = Column(Text, nullable=False)
    analysis_method = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class ThreatRecord(Base):
    __tablename__ = "threat_records"

    id = Column(Integer, primary_key=True, index=True)
    threat_type = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String, nullable=False)
    source = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("source", "domain", "threat_category", name="uq_threat_indicator_source_domain"),
    )

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String, nullable=False, index=True)
    source = Column(String, nullable=False, index=True)
    threat_category = Column(String, nullable=False)
    evidence_status = Column(String, nullable=False)
    evidence_summary = Column(Text, nullable=False)
    verified_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    block_permitted = Column(Boolean, nullable=False, default=False)


class ThreatLookupCache(Base):
    __tablename__ = "threat_lookup_cache"
    __table_args__ = (
        UniqueConstraint("source", "domain", name="uq_threat_lookup_source_domain"),
    )

    id = Column(Integer, primary_key=True, index=True)
    source = Column(String, nullable=False, index=True)
    domain = Column(String, nullable=False, index=True)
    outcome = Column(String, nullable=False)
    threat_category = Column(String, nullable=False)
    evidence_status = Column(String, nullable=False)
    evidence_summary = Column(Text, nullable=False)
    verified_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    block_permitted = Column(Boolean, nullable=False, default=False)


class ThreatFeedStatus(Base):
    __tablename__ = "threat_feed_status"

    source = Column(String, primary_key=True)
    enabled = Column(Boolean, nullable=False, default=False)
    status = Column(String, nullable=False, default="not_configured")
    last_attempted_at = Column(DateTime(timezone=True), nullable=True)
    last_success_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)


class PiracyDomain(Base):
    __tablename__ = "piracy_domains"
    __table_args__ = (UniqueConstraint("domain", name="uq_piracy_domain"),)

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String, nullable=False, index=True)
    source_name = Column(String, nullable=False)
    source_url = Column(String, nullable=False)
    evidence = Column(Text, nullable=False)
    classification_status = Column(String, nullable=False)
    reviewed_at = Column(DateTime(timezone=True), nullable=False)


class SafeAlternative(Base):
    __tablename__ = "safe_alternatives"
    __table_args__ = (
        UniqueConstraint("category", "domain", name="uq_safe_alternative_category_domain"),
    )

    id = Column(Integer, primary_key=True, index=True)
    category = Column(String, nullable=False, index=True)
    service_name = Column(String, nullable=False)
    domain = Column(String, nullable=False)
    reason = Column(Text, nullable=False, default="")
    source_name = Column(String, nullable=False)
    source_url = Column(String, nullable=False)
    verified_at = Column(DateTime(timezone=True), nullable=False)
    active = Column(Boolean, nullable=False, default=True)
    approval_status = Column(String, nullable=False, default="proposed")
    reviewer_subject = Column(Text, nullable=True)


class SafeAlternativeProposal(Base):
    __tablename__ = "safe_alternative_proposals"

    id = Column(Integer, primary_key=True, index=True)
    safe_alternative_id = Column(
        Integer,
        ForeignKey("safe_alternatives.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    status = Column(String, nullable=False, default="pending", index=True)
    category = Column(String, nullable=False, index=True)
    service_name = Column(String, nullable=False)
    domain = Column(String, nullable=False)
    reason = Column(Text, nullable=False)
    source_name = Column(String, nullable=False)
    source_url = Column(String, nullable=False)
    verified_at = Column(DateTime(timezone=True), nullable=False)
    proposed_by = Column(Text, nullable=False)
    proposed_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    reviewed_by = Column(Text, nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    review_note = Column(Text, nullable=True)


class SafeAlternativeAuditLog(Base):
    __tablename__ = "safe_alternative_audit_log"

    id = Column(Integer, primary_key=True, index=True)
    safe_alternative_id = Column(
        Integer,
        ForeignKey("safe_alternatives.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    proposal_id = Column(
        Integer,
        ForeignKey("safe_alternative_proposals.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action = Column(String, nullable=False, index=True)
    actor_subject = Column(Text, nullable=False)
    detail = Column(Text, nullable=False)
    occurred_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), index=True)


class ProtectionEvent(Base):
    __tablename__ = "protection_events"

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String, nullable=False, index=True)
    event_type = Column(String, nullable=False)
    assessment_decision = Column(String, nullable=False, index=True)
    threat_category = Column(String, nullable=False)
    evidence_source = Column(String, nullable=True)
    evidence_status = Column(String, nullable=False)
    explanation = Column(Text, nullable=False)
    recommended_action = Column(Text, nullable=False)
    blocking_action = Column(String, nullable=False, default="none")
    feed_verification_status = Column(String, nullable=False)
    source_verified_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class ProtectionSettings(Base):
    __tablename__ = "protection_settings"

    id = Column(Integer, primary_key=True)
    google_disclosure_acknowledged = Column(Boolean, nullable=False, default=False)
    piracy_blocking_enabled = Column(Boolean, nullable=False, default=False)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class ProtectionHeartbeat(Base):
    __tablename__ = "protection_heartbeat"

    id = Column(Integer, primary_key=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=False)
    extension_version = Column(String, nullable=False)
    rule_count = Column(Integer, nullable=False, default=0)
    sync_error = Column(Text, nullable=True)
