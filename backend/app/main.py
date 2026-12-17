
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from sqlalchemy import inspect, text
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

from .ai_safety import MAX_MESSAGE_LENGTH, analyze_message
from .auth import ReviewerIdentity, get_authorized_reviewer
from .browse_safety import LIMITATIONS, analyze_url, validate_public_url
from .download_safety import inspect_file, sha256_bytes, validate_filename
from .crud import (
    create_ai_analysis,
    create_download_scan,
    create_website_scan,
    get_dashboard_stats,
    get_recent_ai_analysis,
    get_recent_download_scans,
    get_recent_threat_records,
    get_recent_website_scans,
)
from .database import Base, engine, get_db
from .models import (
    AIAnalysisRecord,
    DownloadScan,
    PiracyDomain,
    ProtectionEvent,
    ProtectionSettings,
    SafeAlternative,
    ThreatRecord,
    WebsiteScan,
)
from .protection_service import (
    assess_domain,
    get_blocked_domains,
    get_protection_status,
    get_source_statuses,
    piracy_blocking_available,
    record_extension_heartbeat,
    record_piracy_catalogue_entry,
    refresh_openphish_feed,
    update_protection_settings,
)
from .safe_alternative_service import (
    CatalogueConflict,
    CatalogueNotFound,
    approve_safe_alternative_proposal,
    deactivate_safe_alternative,
    get_safe_alternative_management,
    propose_safe_alternative,
    propose_safe_alternative_update,
    reject_safe_alternative_proposal,
    update_safe_alternative_proposal,
)
from .schemas import (
    AIAnalyzeRequest,
    AIAnalyzeResponse,
    AIAnalysisRecordResponse,
    BrowseCheckRequest,
    BrowseCheckResponse,
    DashboardStats,
    DownloadScanCheckResponse,
    DownloadScanResponse,
    BlockedDomainResponse,
    PiracyCatalogueEntryCreate,
    PiracyCatalogueEntryResponse,
    ProtectionAssessmentRequest,
    ProtectionAssessmentResponse,
    ProtectionEventResponse,
    ProtectionHeartbeatRequest,
    ProtectionSettingsResponse,
    ProtectionSettingsUpdate,
    ProtectionStatusResponse,
    ProtectionRuleStatusUpdate,
    SafeAlternativeResponse,
    SafeAlternativeAdminEntryResponse,
    SafeAlternativeAuditLogResponse,
    SafeAlternativeManagementResponse,
    SafeAlternativeProposalResponse,
    SafeAlternativeReviewDecision,
    SafeAlternativeSubmission,
    ReviewerIdentityResponse,
    ThreatFeedStatusResponse,
    ThreatRecordResponse,
    WebsiteScanResponse,
)

REVIEWER_FRONTEND_ORIGIN = "http://localhost:5173"


@asynccontextmanager
async def lifespan(application: FastAPI):
    Base.metadata.create_all(bind=engine)
    inspector = inspect(engine)
    if "download_scans" in inspector.get_table_names():
        columns = {column["name"] for column in inspector.get_columns("download_scans")}
        if "sha256" not in columns:
            with engine.begin() as connection:
                connection.execute(text("ALTER TABLE download_scans ADD COLUMN sha256 VARCHAR"))
    yield


app = FastAPI(
    title="TrustGuard API",
    description="Personal Digital Safety and Trust Platform",
    version="1.0.0",
    lifespan=lifespan,
)

# Allow the React frontend to communicate with the backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[REVIEWER_FRONTEND_ORIGIN],
    allow_origin_regex=r"chrome-extension://[a-p]{32}",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def home():
    return {
        "message": "Welcome to TrustGuard API",
        "status": "running"
    }

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "application": "TrustGuard",
        "message": "Backend is working successfully"
    }

@app.post("/api/browse/check", response_model=BrowseCheckResponse)
def browse_check(request: BrowseCheckRequest, db: Session = Depends(get_db)):
    submitted_url, domain = validate_public_url(request.url)
    risk_level, risk_score, reasons = analyze_url(submitted_url, domain)
    scan_timestamp = datetime.now(timezone.utc)

    try:
        create_website_scan(
            db=db,
            url=submitted_url,
            domain=domain,
            risk_level=risk_level,
            detected_reason=" | ".join(reasons),
        )
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to save the website scan result")

    return BrowseCheckResponse(
        submitted_url=submitted_url,
        risk_level=risk_level,
        risk_score=risk_score,
        reasons=reasons,
        scan_timestamp=scan_timestamp,
        scan_method="Transparent heuristic URL analysis",
        limitations=[LIMITATIONS],
    )


@app.post("/api/ai/analyze", response_model=AIAnalyzeResponse)
def ai_analyze(request: AIAnalyzeRequest, db: Session = Depends(get_db)):
    text = request.text.strip()
    if not text:
        raise HTTPException(status_code=400, detail="Enter a message to analyze.")
    if len(text) > MAX_MESSAGE_LENGTH:
        raise HTTPException(status_code=400, detail="The message exceeds the 5000-character limit.")

    category = request.category.strip() if request.category.strip() in {"SMS", "WhatsApp", "Email", "Other"} else "Other"
    risk_level, risk_score, indicators, explanation, recommendations = analyze_message(text, category)
    analysis_timestamp = datetime.now(timezone.utc)

    try:
        create_ai_analysis(
            db=db,
            category=category,
            text_length=len(text),
            risk_level=risk_level,
            risk_score=risk_score,
            warning_indicators=" | ".join(indicators),
            explanation=explanation,
        )
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to save the message analysis")

    return AIAnalyzeResponse(
        submitted_text=text,
        category=category,
        risk_level=risk_level,
        risk_score=risk_score,
        warning_indicators=indicators,
        explanation=explanation,
        recommended_actions=recommendations,
        analysis_timestamp=analysis_timestamp,
        analysis_method="Rule-based heuristic text analysis; no external AI provider or threat-intelligence feed is connected",
        limitations=[
            "Heuristic analysis can produce false positives and false negatives.",
            "No links are opened or visited, and no external AI model is connected.",
            "This analysis cannot guarantee that a message is legitimate or safe.",
        ],
    )


@app.post("/api/download/scan", response_model=DownloadScanCheckResponse)
async def download_scan(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not file.filename:
        raise HTTPException(status_code=400, detail="A valid filename is required.")

    try:
        filename = validate_filename(file.filename)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    try:
        content = await file.read()
    except Exception:
        raise HTTPException(status_code=400, detail="The uploaded file could not be read.")
    finally:
        await file.close()

    try:
        file_type, risk_level, risk_score, reasons = inspect_file(filename, file.content_type or "", content)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    sha256 = sha256_bytes(content)
    scan_timestamp = datetime.now(timezone.utc)

    try:
        create_download_scan(
            db=db,
            filename=filename,
            file_type=file_type,
            file_size=len(content),
            sha256=sha256,
            risk_level=risk_level,
            detected_reason=" | ".join(reasons),
        )
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to save the download scan result")

    return DownloadScanCheckResponse(
        filename=filename,
        file_type=file_type,
        file_size=len(content),
        sha256=sha256,
        risk_level=risk_level,
        risk_score=risk_score,
        scan_status="completed",
        reasons=reasons,
        scan_timestamp=scan_timestamp,
        scan_method="Static signature, extension, MIME, filename and size analysis",
        limitations=[
            "Heuristic-only analysis; the file was not executed or opened as a program.",
            "No malware engine or verified threat-intelligence feed is connected; this cannot guarantee the file is safe.",
        ],
    )


@app.get("/api/dashboard/stats", response_model=DashboardStats)
def dashboard_stats(db: Session = Depends(get_db)):
    try:
        stats = get_dashboard_stats(db)
        stats["protection_status"] = get_protection_status(db)["protection_status"]
        return stats
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve dashboard statistics")


@app.get("/api/scans/websites", response_model=list[WebsiteScanResponse])
def recent_website_scans(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    try:
        return get_recent_website_scans(db, limit)
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve website scans")


@app.get("/api/ai/analyses", response_model=list[AIAnalysisRecordResponse])
def recent_ai_analyses(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    try:
        return get_recent_ai_analysis(db, limit)
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve AI analysis history")


@app.get("/api/scans/downloads", response_model=list[DownloadScanResponse])
def recent_download_scans(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    try:
        return get_recent_download_scans(db, limit)
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve download scans")


@app.get("/api/threats", response_model=list[ThreatRecordResponse])
def recent_threat_records(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    try:
        return get_recent_threat_records(db, limit)
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve threat records")


@app.post("/api/protection/assess", response_model=ProtectionAssessmentResponse)
def protection_assessment(request: ProtectionAssessmentRequest, db: Session = Depends(get_db)):
    try:
        return assess_domain(db, request.domain)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to save the protection assessment")


@app.get("/api/protection/status", response_model=ProtectionStatusResponse)
def protection_status(db: Session = Depends(get_db)):
    try:
        return get_protection_status(db)
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve protection status")


@app.get("/api/protection/events", response_model=list[ProtectionEventResponse])
def recent_protection_events(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    try:
        return (
            db.query(ProtectionEvent)
            .order_by(ProtectionEvent.created_at.desc(), ProtectionEvent.id.desc())
            .limit(limit)
            .all()
        )
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve protection events")


@app.post(
    "/api/protection/events/{event_id}/rule-status",
    response_model=ProtectionEventResponse,
)
def protection_event_rule_status(
    event_id: int,
    request: ProtectionRuleStatusUpdate,
    db: Session = Depends(get_db),
):
    try:
        event = db.query(ProtectionEvent).filter(ProtectionEvent.id == event_id).first()
        if event is None:
            raise HTTPException(status_code=404, detail="Protection event not found")
        if event.assessment_decision not in {"CONFIRMED_MALICIOUS", "CONFIRMED_PIRACY"}:
            raise HTTPException(status_code=409, detail="Only confirmed protection events can have block-rule status")
        event.blocking_action = "rule_installed" if request.installed else "sync_failed"
        db.commit()
        db.refresh(event)
        return event
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to update block-rule status")


@app.get("/api/protection/blocked-domains", response_model=list[BlockedDomainResponse])
def protection_blocked_domains(db: Session = Depends(get_db)):
    try:
        return get_blocked_domains(db)
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve blockable domains")


@app.get("/api/protection/feeds", response_model=list[ThreatFeedStatusResponse])
def protection_feed_statuses(db: Session = Depends(get_db)):
    try:
        return get_source_statuses(db)
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve threat-source status")


@app.post("/api/protection/feeds/refresh", response_model=list[ThreatFeedStatusResponse])
def refresh_protection_feeds(db: Session = Depends(get_db)):
    try:
        refresh_openphish_feed(db)
        return get_source_statuses(db)
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to refresh threat-source status")


@app.get("/api/protection/settings", response_model=ProtectionSettingsResponse)
def protection_settings(db: Session = Depends(get_db)):
    try:
        settings = db.query(ProtectionSettings).filter(ProtectionSettings.id == 1).first()
        return {
            "google_disclosure_acknowledged": settings.google_disclosure_acknowledged if settings else False,
            "piracy_blocking_enabled": settings.piracy_blocking_enabled if settings else False,
            "piracy_blocking_available": piracy_blocking_available(db),
        }
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve protection settings")


@app.put("/api/protection/settings", response_model=ProtectionSettingsResponse)
def change_protection_settings(
    request: ProtectionSettingsUpdate,
    db: Session = Depends(get_db),
):
    try:
        settings = update_protection_settings(
            db,
            request.google_disclosure_acknowledged,
            request.piracy_blocking_enabled,
        )
        return {
            "google_disclosure_acknowledged": settings.google_disclosure_acknowledged,
            "piracy_blocking_enabled": settings.piracy_blocking_enabled,
            "piracy_blocking_available": piracy_blocking_available(db),
        }
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error))
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to update protection settings")


@app.post("/api/protection/heartbeat", status_code=204)
def protection_heartbeat(
    request: ProtectionHeartbeatRequest,
    db: Session = Depends(get_db),
):
    try:
        record_extension_heartbeat(
            db,
            request.extension_version,
            request.rule_count,
            request.sync_error,
        )
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to record extension status")


@app.get("/api/protection/piracy-catalogue", response_model=list[PiracyCatalogueEntryResponse])
def piracy_catalogue(db: Session = Depends(get_db)):
    try:
        return (
            db.query(PiracyDomain)
            .order_by(PiracyDomain.domain.asc())
            .all()
        )
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve the piracy catalogue")


@app.post("/api/protection/piracy-catalogue", response_model=PiracyCatalogueEntryResponse, status_code=201)
def add_piracy_catalogue_entry(
    request: PiracyCatalogueEntryCreate,
    db: Session = Depends(get_db),
):
    try:
        return record_piracy_catalogue_entry(db, request.model_dump())
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error))
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to save the reviewed catalogue entry")


@app.get("/api/protection/alternatives", response_model=list[SafeAlternativeResponse])
def protection_alternatives(
    category: str = Query(min_length=1, max_length=80),
    db: Session = Depends(get_db),
):
    try:
        return (
            db.query(SafeAlternative)
            .filter(
                SafeAlternative.category == category,
                SafeAlternative.active.is_(True),
                SafeAlternative.approval_status == "approved",
                SafeAlternative.reason != "",
                SafeAlternative.verified_at >= datetime.now(timezone.utc) - timedelta(days=180),
            )
            .order_by(SafeAlternative.service_name.asc())
            .all()
        )
    except SQLAlchemyError:
        raise HTTPException(status_code=500, detail="Unable to retrieve verified alternatives")


def _raise_safe_alternative_error(db: Session, error: Exception) -> None:
    db.rollback()
    if isinstance(error, CatalogueNotFound):
        raise HTTPException(status_code=404, detail=str(error)) from error
    if isinstance(error, CatalogueConflict):
        raise HTTPException(status_code=409, detail=str(error)) from error
    if isinstance(error, ValueError):
        raise HTTPException(status_code=422, detail=str(error)) from error
    raise error


@app.get("/api/admin/safe-alternatives/reviewer", response_model=ReviewerIdentityResponse)
def reviewer_identity(reviewer: ReviewerIdentity = Depends(get_authorized_reviewer)):
    return {"subject": reviewer.subject}


@app.get(
    "/api/admin/safe-alternatives",
    response_model=SafeAlternativeManagementResponse,
)
def safe_alternative_management(
    db: Session = Depends(get_db),
    reviewer: ReviewerIdentity = Depends(get_authorized_reviewer),
):
    try:
        return get_safe_alternative_management(db)
    except SQLAlchemyError as error:
        raise HTTPException(status_code=500, detail="Unable to retrieve catalogue review history") from error


@app.post(
    "/api/admin/safe-alternatives",
    response_model=SafeAlternativeProposalResponse,
    status_code=201,
)
def create_safe_alternative_proposal(
    request: SafeAlternativeSubmission,
    db: Session = Depends(get_db),
    reviewer: ReviewerIdentity = Depends(get_authorized_reviewer),
):
    try:
        proposal = propose_safe_alternative(db, request, reviewer.subject)
        db.commit()
        db.refresh(proposal)
        return proposal
    except (CatalogueConflict, CatalogueNotFound, ValueError) as error:
        _raise_safe_alternative_error(db, error)
    except SQLAlchemyError as error:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to save the catalogue proposal") from error


@app.post(
    "/api/admin/safe-alternatives/{alternative_id}/proposals",
    response_model=SafeAlternativeProposalResponse,
    status_code=201,
)
def create_safe_alternative_update_proposal(
    alternative_id: int,
    request: SafeAlternativeSubmission,
    db: Session = Depends(get_db),
    reviewer: ReviewerIdentity = Depends(get_authorized_reviewer),
):
    try:
        proposal = propose_safe_alternative_update(db, alternative_id, request, reviewer.subject)
        db.commit()
        db.refresh(proposal)
        return proposal
    except (CatalogueConflict, CatalogueNotFound, ValueError) as error:
        _raise_safe_alternative_error(db, error)
    except SQLAlchemyError as error:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to save the catalogue update proposal") from error


@app.put(
    "/api/admin/safe-alternatives/proposals/{proposal_id}",
    response_model=SafeAlternativeProposalResponse,
)
def edit_safe_alternative_proposal(
    proposal_id: int,
    request: SafeAlternativeSubmission,
    db: Session = Depends(get_db),
    reviewer: ReviewerIdentity = Depends(get_authorized_reviewer),
):
    try:
        proposal = update_safe_alternative_proposal(db, proposal_id, request, reviewer.subject)
        db.commit()
        db.refresh(proposal)
        return proposal
    except (CatalogueConflict, CatalogueNotFound, ValueError) as error:
        _raise_safe_alternative_error(db, error)
    except SQLAlchemyError as error:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to update the catalogue proposal") from error


@app.post(
    "/api/admin/safe-alternatives/proposals/{proposal_id}/approve",
    response_model=SafeAlternativeAdminEntryResponse,
)
def approve_safe_alternative(
    proposal_id: int,
    request: SafeAlternativeReviewDecision,
    db: Session = Depends(get_db),
    reviewer: ReviewerIdentity = Depends(get_authorized_reviewer),
):
    try:
        _, alternative = approve_safe_alternative_proposal(
            db,
            proposal_id,
            reviewer.subject,
            request.review_note,
        )
        db.commit()
        db.refresh(alternative)
        return alternative
    except (CatalogueConflict, CatalogueNotFound, ValueError) as error:
        _raise_safe_alternative_error(db, error)
    except SQLAlchemyError as error:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to approve the catalogue proposal") from error


@app.post(
    "/api/admin/safe-alternatives/proposals/{proposal_id}/reject",
    response_model=SafeAlternativeProposalResponse,
)
def reject_safe_alternative(
    proposal_id: int,
    request: SafeAlternativeReviewDecision,
    db: Session = Depends(get_db),
    reviewer: ReviewerIdentity = Depends(get_authorized_reviewer),
):
    try:
        proposal = reject_safe_alternative_proposal(
            db,
            proposal_id,
            reviewer.subject,
            request.review_note,
        )
        db.commit()
        db.refresh(proposal)
        return proposal
    except (CatalogueConflict, CatalogueNotFound, ValueError) as error:
        _raise_safe_alternative_error(db, error)
    except SQLAlchemyError as error:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to reject the catalogue proposal") from error


@app.post(
    "/api/admin/safe-alternatives/{alternative_id}/deactivate",
    response_model=SafeAlternativeAdminEntryResponse,
)
def deactivate_safe_alternative_entry(
    alternative_id: int,
    db: Session = Depends(get_db),
    reviewer: ReviewerIdentity = Depends(get_authorized_reviewer),
):
    try:
        alternative = deactivate_safe_alternative(db, alternative_id, reviewer.subject)
        db.commit()
        db.refresh(alternative)
        return alternative
    except (CatalogueConflict, CatalogueNotFound, ValueError) as error:
        _raise_safe_alternative_error(db, error)
    except SQLAlchemyError as error:
        db.rollback()
        raise HTTPException(status_code=500, detail="Unable to deactivate the catalogue entry") from error
