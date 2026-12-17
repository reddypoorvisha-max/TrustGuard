from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from .models import SafeAlternative, SafeAlternativeAuditLog, SafeAlternativeProposal
from .protection_service import normalize_domain

SUPPORTED_CATEGORIES = {"piracy"}
ALTERNATIVE_VERIFICATION_WINDOW = timedelta(days=180)
RESERVED_SUFFIXES = (".example", ".invalid", ".test", ".onion")


class CatalogueConflict(ValueError):
    pass


class CatalogueNotFound(LookupError):
    pass


def _clean_text(value: str, field: str, minimum: int, maximum: int) -> str:
    cleaned = value.strip()
    if len(cleaned) < minimum or len(cleaned) > maximum or any(ord(char) < 32 for char in cleaned):
        raise ValueError(f"{field} must contain between {minimum} and {maximum} printable characters.")
    return cleaned


def _validated_submission(submission) -> dict:
    category = _clean_text(submission.category, "Category", 1, 80).lower()
    if category not in SUPPORTED_CATEGORIES:
        raise ValueError("This service category is not supported by the verified catalogue.")

    domain = normalize_domain(submission.domain)
    if domain.endswith(RESERVED_SUFFIXES):
        raise ValueError("Reserved or non-public domains cannot be catalogue destinations.")

    source_url = _clean_text(submission.source_url, "Verification source URL", 8, 2048)
    try:
        parsed_source = urlsplit(source_url)
        source_port = parsed_source.port
    except ValueError as error:
        raise ValueError("The verification source URL is malformed.") from error
    if parsed_source.scheme.lower() != "https" or not parsed_source.hostname:
        raise ValueError("The verification source must be a public HTTPS URL.")
    if parsed_source.username or parsed_source.password or source_port not in (None, 443):
        raise ValueError("The verification source URL cannot contain credentials or a non-HTTPS port.")
    source_domain = normalize_domain(parsed_source.hostname)
    if source_domain.endswith(RESERVED_SUFFIXES):
        raise ValueError("Reserved or non-public verification sources are not allowed.")

    verified_at = submission.verified_at
    if verified_at.tzinfo is None or verified_at.utcoffset() is None:
        verified_at = verified_at.replace(tzinfo=timezone.utc)
    verified_at = verified_at.astimezone(timezone.utc)
    now = datetime.now(timezone.utc)
    if verified_at > now or now - verified_at > ALTERNATIVE_VERIFICATION_WINDOW:
        raise ValueError("The verification date must be current and within the last 180 days.")

    return {
        "category": category,
        "service_name": _clean_text(submission.service_name, "Website name", 2, 120),
        "domain": domain,
        "reason": _clean_text(submission.reason, "Suitability explanation", 10, 500),
        "source_name": _clean_text(submission.source_name, "Verification source name", 2, 120),
        "source_url": source_url,
        "verified_at": verified_at,
    }


def _audit(
    db: Session,
    action: str,
    actor_subject: str,
    detail: str,
    safe_alternative_id: int | None = None,
    proposal_id: int | None = None,
) -> None:
    db.add(
        SafeAlternativeAuditLog(
            safe_alternative_id=safe_alternative_id,
            proposal_id=proposal_id,
            action=action,
            actor_subject=actor_subject,
            detail=detail,
        )
    )


def _pending_proposal_exists(db: Session, category: str, domain: str, exclude_id: int | None = None) -> bool:
    query = db.query(SafeAlternativeProposal.id).filter(
        SafeAlternativeProposal.category == category,
        SafeAlternativeProposal.domain == domain,
        SafeAlternativeProposal.status == "pending",
    )
    if exclude_id is not None:
        query = query.filter(SafeAlternativeProposal.id != exclude_id)
    return query.first() is not None


def propose_safe_alternative(db: Session, submission, reviewer_subject: str) -> SafeAlternativeProposal:
    fields = _validated_submission(submission)
    existing = (
        db.query(SafeAlternative)
        .filter(
            SafeAlternative.category == fields["category"],
            SafeAlternative.domain == fields["domain"],
        )
        .first()
    )
    if existing is not None and existing.active and existing.approval_status == "approved":
        raise CatalogueConflict("This verified alternative already exists; submit an update proposal instead.")
    if _pending_proposal_exists(db, fields["category"], fields["domain"]):
        raise CatalogueConflict("A pending proposal already exists for this category and domain.")

    proposal = SafeAlternativeProposal(
        safe_alternative_id=existing.id if existing else None,
        status="pending",
        proposed_by=reviewer_subject,
        **fields,
    )
    db.add(proposal)
    db.flush()
    _audit(db, "proposed", reviewer_subject, "A safer alternative was proposed for review.", proposal_id=proposal.id)
    return proposal


def propose_safe_alternative_update(
    db: Session,
    alternative_id: int,
    submission,
    reviewer_subject: str,
) -> SafeAlternativeProposal:
    alternative = db.query(SafeAlternative).filter(SafeAlternative.id == alternative_id).first()
    if alternative is None:
        raise CatalogueNotFound("Safe alternative not found.")

    fields = _validated_submission(submission)
    duplicate = (
        db.query(SafeAlternative.id)
        .filter(
            SafeAlternative.category == fields["category"],
            SafeAlternative.domain == fields["domain"],
            SafeAlternative.id != alternative_id,
        )
        .first()
    )
    if duplicate is not None:
        raise CatalogueConflict("Another catalogue entry already uses this category and domain.")
    if _pending_proposal_exists(db, fields["category"], fields["domain"]):
        raise CatalogueConflict("A pending proposal already exists for this category and domain.")

    proposal = SafeAlternativeProposal(
        safe_alternative_id=alternative.id,
        status="pending",
        proposed_by=reviewer_subject,
        **fields,
    )
    db.add(proposal)
    db.flush()
    _audit(
        db,
        "update_proposed",
        reviewer_subject,
        "An update to a verified alternative was proposed for review.",
        safe_alternative_id=alternative.id,
        proposal_id=proposal.id,
    )
    return proposal


def update_safe_alternative_proposal(
    db: Session,
    proposal_id: int,
    submission,
    reviewer_subject: str,
) -> SafeAlternativeProposal:
    proposal = db.query(SafeAlternativeProposal).filter(SafeAlternativeProposal.id == proposal_id).first()
    if proposal is None:
        raise CatalogueNotFound("Safe alternative proposal not found.")
    if proposal.status != "pending":
        raise CatalogueConflict("Only pending proposals can be edited.")

    fields = _validated_submission(submission)
    if _pending_proposal_exists(db, fields["category"], fields["domain"], exclude_id=proposal.id):
        raise CatalogueConflict("A pending proposal already exists for this category and domain.")
    for key, value in fields.items():
        setattr(proposal, key, value)
    _audit(
        db,
        "proposal_updated",
        reviewer_subject,
        "A pending safer alternative proposal was edited.",
        safe_alternative_id=proposal.safe_alternative_id,
        proposal_id=proposal.id,
    )
    return proposal


def approve_safe_alternative_proposal(
    db: Session,
    proposal_id: int,
    reviewer_subject: str,
    review_note: str | None,
) -> tuple[SafeAlternativeProposal, SafeAlternative]:
    proposal = db.query(SafeAlternativeProposal).filter(SafeAlternativeProposal.id == proposal_id).first()
    if proposal is None:
        raise CatalogueNotFound("Safe alternative proposal not found.")
    if proposal.status != "pending":
        raise CatalogueConflict("Only pending proposals can be approved.")
    if proposal.proposed_by == reviewer_subject:
        raise CatalogueConflict("A proposal cannot be approved by its proposer.")

    fields = _validated_submission(proposal)
    alternative = None
    if proposal.safe_alternative_id is not None:
        alternative = (
            db.query(SafeAlternative)
            .filter(SafeAlternative.id == proposal.safe_alternative_id)
            .first()
        )
        if alternative is None:
            raise CatalogueNotFound("The proposed catalogue entry no longer exists.")

    duplicate_query = db.query(SafeAlternative.id).filter(
        SafeAlternative.category == fields["category"],
        SafeAlternative.domain == fields["domain"],
    )
    if alternative is not None:
        duplicate_query = duplicate_query.filter(SafeAlternative.id != alternative.id)
    if duplicate_query.first() is not None:
        raise CatalogueConflict("Another catalogue entry already uses this category and domain.")

    if alternative is None:
        alternative = SafeAlternative(**fields)
        db.add(alternative)
        db.flush()
        action = "approved"
    else:
        for key, value in fields.items():
            setattr(alternative, key, value)
        action = "update_approved"

    alternative.active = True
    alternative.approval_status = "approved"
    alternative.reviewer_subject = reviewer_subject
    proposal.status = "approved"
    proposal.reviewed_by = reviewer_subject
    proposal.reviewed_at = datetime.now(timezone.utc)
    proposal.review_note = _clean_text(review_note, "Review note", 1, 1000) if review_note else None
    _audit(
        db,
        action,
        reviewer_subject,
        "The proposal was approved after reviewer verification.",
        safe_alternative_id=alternative.id,
        proposal_id=proposal.id,
    )
    return proposal, alternative


def reject_safe_alternative_proposal(
    db: Session,
    proposal_id: int,
    reviewer_subject: str,
    review_note: str | None,
) -> SafeAlternativeProposal:
    proposal = db.query(SafeAlternativeProposal).filter(SafeAlternativeProposal.id == proposal_id).first()
    if proposal is None:
        raise CatalogueNotFound("Safe alternative proposal not found.")
    if proposal.status != "pending":
        raise CatalogueConflict("Only pending proposals can be rejected.")

    proposal.status = "rejected"
    proposal.reviewed_by = reviewer_subject
    proposal.reviewed_at = datetime.now(timezone.utc)
    proposal.review_note = _clean_text(review_note, "Review note", 1, 1000) if review_note else None
    _audit(
        db,
        "rejected",
        reviewer_subject,
        proposal.review_note or "The proposal was not approved.",
        safe_alternative_id=proposal.safe_alternative_id,
        proposal_id=proposal.id,
    )
    return proposal


def deactivate_safe_alternative(db: Session, alternative_id: int, reviewer_subject: str) -> SafeAlternative:
    alternative = db.query(SafeAlternative).filter(SafeAlternative.id == alternative_id).first()
    if alternative is None:
        raise CatalogueNotFound("Safe alternative not found.")
    if not alternative.active or alternative.approval_status != "approved":
        raise CatalogueConflict("Only active, approved alternatives can be deactivated.")

    alternative.active = False
    alternative.approval_status = "inactive"
    alternative.reviewer_subject = reviewer_subject
    _audit(
        db,
        "deactivated",
        reviewer_subject,
        "The verified alternative was deactivated.",
        safe_alternative_id=alternative.id,
    )
    return alternative


def get_safe_alternative_management(db: Session) -> dict:
    entries = db.query(SafeAlternative).order_by(SafeAlternative.category, SafeAlternative.service_name).all()
    proposals = (
        db.query(SafeAlternativeProposal)
        .order_by(SafeAlternativeProposal.proposed_at.desc(), SafeAlternativeProposal.id.desc())
        .limit(200)
        .all()
    )
    audit_log = (
        db.query(SafeAlternativeAuditLog)
        .order_by(SafeAlternativeAuditLog.occurred_at.desc(), SafeAlternativeAuditLog.id.desc())
        .limit(200)
        .all()
    )
    return {"entries": entries, "proposals": proposals, "audit_log": audit_log}
