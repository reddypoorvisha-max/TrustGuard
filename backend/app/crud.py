from sqlalchemy import func
from sqlalchemy.orm import Session

from .models import AIAnalysisRecord, DownloadScan, ThreatRecord, WebsiteScan


def get_dashboard_stats(db: Session) -> dict:
    websites_checked = db.query(func.count(WebsiteScan.id)).scalar() or 0
    downloads_scanned = db.query(func.count(DownloadScan.id)).scalar() or 0
    threats_detected = db.query(func.count(ThreatRecord.id)).scalar() or 0
    ai_analyses = db.query(func.count(AIAnalysisRecord.id)).scalar() or 0

    protection_status = "Setup pending" if websites_checked == 0 and downloads_scanned == 0 and ai_analyses == 0 else "Monitoring"

    return {
        "websites_checked": websites_checked,
        "downloads_scanned": downloads_scanned,
        "threats_detected": threats_detected,
        "ai_analyses": ai_analyses,
        "protection_status": protection_status,
    }


def create_website_scan(
    db: Session,
    url: str,
    domain: str,
    risk_level: str,
    detected_reason: str,
):
    record = WebsiteScan(
        url=url,
        domain=domain,
        risk_level=risk_level,
        scan_status="completed",
        detected_reason=detected_reason,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def get_recent_website_scans(db: Session, limit: int):
    return (
        db.query(WebsiteScan)
        .order_by(WebsiteScan.created_at.desc(), WebsiteScan.id.desc())
        .limit(limit)
        .all()
    )


def create_download_scan(
    db: Session,
    filename: str,
    file_type: str,
    file_size: int,
    sha256: str,
    risk_level: str,
    detected_reason: str,
):
    record = DownloadScan(
        filename=filename,
        file_type=file_type,
        file_size=file_size,
        sha256=sha256,
        scan_status="completed",
        risk_level=risk_level,
        detected_reason=detected_reason,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def create_ai_analysis(
    db: Session,
    category: str,
    text_length: int,
    risk_level: str,
    risk_score: int,
    warning_indicators: str,
    explanation: str,
):
    record = AIAnalysisRecord(
        category=category,
        text_length=text_length,
        risk_level=risk_level,
        risk_score=risk_score,
        warning_indicators=warning_indicators,
        explanation=explanation,
        analysis_method="Rule-based heuristic text analysis",
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def get_recent_ai_analysis(db: Session, limit: int):
    return (
        db.query(AIAnalysisRecord)
        .order_by(AIAnalysisRecord.created_at.desc(), AIAnalysisRecord.id.desc())
        .limit(limit)
        .all()
    )


def get_recent_download_scans(db: Session, limit: int):
    return (
        db.query(DownloadScan)
        .order_by(DownloadScan.created_at.desc(), DownloadScan.id.desc())
        .limit(limit)
        .all()
    )


def get_recent_threat_records(db: Session, limit: int):
    return (
        db.query(ThreatRecord)
        .order_by(ThreatRecord.created_at.desc(), ThreatRecord.id.desc())
        .limit(limit)
        .all()
    )
