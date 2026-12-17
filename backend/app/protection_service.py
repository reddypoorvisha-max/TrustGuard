import ipaddress
import json
import os
import re
import threading
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import httpx
import idna
from sqlalchemy import func
from sqlalchemy.orm import Session

from .models import (
    PiracyDomain,
    ProtectionEvent,
    ProtectionHeartbeat,
    ProtectionSettings,
    SafeAlternative,
    ThreatFeedStatus,
    ThreatIndicator,
    ThreatLookupCache,
)


OPENPHISH_SOURCE = "OpenPhish Community Feed"
GOOGLE_SOURCE = "Google Safe Browsing"
URLHAUS_SOURCE = "URLhaus Community API"
OPENPHISH_FEED_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
GOOGLE_LOOKUP_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
URLHAUS_HOST_URL = "https://urlhaus-api.abuse.ch/v1/host/"
OPENPHISH_REFRESH_INTERVAL = timedelta(hours=12)
URLHAUS_CACHE_INTERVAL = timedelta(minutes=5)
GOOGLE_NEGATIVE_CACHE_INTERVAL = timedelta(seconds=60)
URLHAUS_BLOCK_FRESHNESS = timedelta(hours=48)
PIRACY_REVIEW_FRESHNESS = timedelta(days=90)
EVENT_DEDUP_INTERVAL = timedelta(minutes=10)
MAX_OPENPHISH_BYTES = 5 * 1024 * 1024
_openphish_refresh_lock = threading.Lock()


class SourceUnavailable(Exception):
    def __init__(self, source: str, message: str):
        super().__init__(message)
        self.source = source


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _env_enabled(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


def normalize_domain(raw_domain: str) -> str:
    value = raw_domain.strip().rstrip(".")
    if not value or any(character in value for character in "/\\@?#:") or any(character.isspace() for character in value):
        raise ValueError("Provide a hostname only, without a scheme, port, path, or credentials.")

    try:
        normalized = idna.encode(value, uts46=True, std3_rules=True).decode("ascii").lower()
    except idna.IDNAError as error:
        raise ValueError("The hostname is not a valid internationalized domain name.") from error
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        address = None

    if address is not None:
        raise ValueError("IP addresses are not supported for domain protection checks.")
    if len(normalized) > 253 or not normalized or any(len(label) > 63 for label in normalized.split(".")):
        raise ValueError("The hostname is invalid.")
    if "." not in normalized:
        raise ValueError("A fully qualified public hostname is required.")
    if normalized == "localhost" or normalized.endswith((".localhost", ".local", ".internal", ".lan", ".home")):
        raise ValueError("Local and internal hostnames are not assessed.")
    return normalized


def _settings(db: Session) -> ProtectionSettings:
    settings = db.query(ProtectionSettings).filter(ProtectionSettings.id == 1).first()
    if settings is None:
        settings = ProtectionSettings(
            id=1,
            google_disclosure_acknowledged=False,
            piracy_blocking_enabled=False,
        )
        db.add(settings)
        db.commit()
        db.refresh(settings)
    return settings


def piracy_blocking_available(db: Session) -> bool:
    if not _env_enabled("TRUSTGUARD_PIRACY_POLICY_REVIEWED"):
        return False
    cutoff = _utcnow() - PIRACY_REVIEW_FRESHNESS
    return (
        db.query(PiracyDomain.id)
        .filter(
            PiracyDomain.classification_status == "confirmed",
            PiracyDomain.reviewed_at >= cutoff,
        )
        .first()
        is not None
    )


def _feed_status(db: Session, source: str) -> ThreatFeedStatus:
    status = db.query(ThreatFeedStatus).filter(ThreatFeedStatus.source == source).first()
    if status is None:
        status = ThreatFeedStatus(source=source, enabled=False, status="not_configured")
        db.add(status)
        db.commit()
        db.refresh(status)
    return status


def _set_feed_status(
    db: Session,
    source: str,
    *,
    enabled: bool,
    status: str,
    attempted_at: datetime | None = None,
    succeeded_at: datetime | None = None,
    error: str | None = None,
) -> ThreatFeedStatus:
    feed_status = _feed_status(db, source)
    feed_status.enabled = enabled
    feed_status.status = status
    if attempted_at is not None:
        feed_status.last_attempted_at = attempted_at
    if succeeded_at is not None:
        feed_status.last_success_at = succeeded_at
    feed_status.last_error = error
    db.commit()
    db.refresh(feed_status)
    return feed_status


def _provider_configurations(db: Session) -> list[dict]:
    settings = _settings(db)
    openphish_enabled = _env_enabled("TRUSTGUARD_OPENPHISH_ENABLED")
    google_key_present = bool(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip())
    google_enabled = google_key_present and settings.google_disclosure_acknowledged
    urlhaus_enabled = bool(os.getenv("URLHAUS_AUTH_KEY", "").strip())

    configurations = [
        {
            "source": OPENPHISH_SOURCE,
            "enabled": openphish_enabled,
            "configured": openphish_enabled,
        },
        {
            "source": GOOGLE_SOURCE,
            "enabled": google_enabled,
            "configured": google_enabled,
        },
        {
            "source": URLHAUS_SOURCE,
            "enabled": urlhaus_enabled,
            "configured": urlhaus_enabled,
        },
    ]
    for configuration in configurations:
        if not configuration["configured"]:
            _feed_status(db, configuration["source"])
            status = "not_configured"
            if configuration["source"] == GOOGLE_SOURCE and google_key_present and not settings.google_disclosure_acknowledged:
                status = "awaiting_user_disclosure"
            _set_feed_status(
                db,
                configuration["source"],
                enabled=False,
                status=status,
                error=None,
            )
        else:
            _feed_status(db, configuration["source"]).enabled = True
            db.commit()
    return configurations


def _mark_source_error(db: Session, source: str, error: str) -> None:
    _set_feed_status(
        db,
        source,
        enabled=True,
        status="error",
        attempted_at=_utcnow(),
        error=error,
    )


def _parse_openphish_feed(content: bytes) -> set[str]:
    try:
        lines = content.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise SourceUnavailable(OPENPHISH_SOURCE, "The community feed was not valid UTF-8.") from error

    domains: set[str] = set()
    for line in lines:
        indicator = line.strip()
        if not indicator or indicator.startswith("#"):
            continue
        try:
            parsed = urlsplit(indicator)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                continue
            domains.add(normalize_domain(parsed.hostname))
        except (ValueError, idna.IDNAError):
            continue
    if not domains:
        raise SourceUnavailable(OPENPHISH_SOURCE, "The feed contained no valid host indicators.")
    return domains


def _download_openphish_feed() -> set[str]:
    try:
        with httpx.Client(timeout=15.0, follow_redirects=False) as client:
            with client.stream("GET", OPENPHISH_FEED_URL) as response:
                if response.status_code != 200:
                    raise SourceUnavailable(OPENPHISH_SOURCE, f"Feed request returned HTTP {response.status_code}.")
                content_length = response.headers.get("content-length")
                if content_length and int(content_length) > MAX_OPENPHISH_BYTES:
                    raise SourceUnavailable(OPENPHISH_SOURCE, "The feed exceeded the configured size limit.")
                content = bytearray()
                for chunk in response.iter_bytes():
                    content.extend(chunk)
                    if len(content) > MAX_OPENPHISH_BYTES:
                        raise SourceUnavailable(OPENPHISH_SOURCE, "The feed exceeded the configured size limit.")
    except httpx.TimeoutException as error:
        raise SourceUnavailable(OPENPHISH_SOURCE, "Feed request timed out.") from error
    except httpx.HTTPError as error:
        raise SourceUnavailable(OPENPHISH_SOURCE, "Feed request failed.") from error
    except ValueError as error:
        raise SourceUnavailable(OPENPHISH_SOURCE, "Feed response headers were invalid.") from error
    return _parse_openphish_feed(bytes(content))


def refresh_openphish_feed(db: Session, force: bool = False) -> ThreatFeedStatus:
    if not _env_enabled("TRUSTGUARD_OPENPHISH_ENABLED"):
        return _set_feed_status(
            db,
            OPENPHISH_SOURCE,
            enabled=False,
            status="not_configured",
            error=None,
        )

    with _openphish_refresh_lock:
        status = _feed_status(db, OPENPHISH_SOURCE)
        now = _utcnow()
        if (
            not force
            and status.last_success_at is not None
            and now - _as_utc(status.last_success_at) < OPENPHISH_REFRESH_INTERVAL
        ):
            return status
        if (
            not force
            and status.last_attempted_at is not None
            and status.last_success_at is None
            and now - _as_utc(status.last_attempted_at) < timedelta(minutes=5)
        ):
            return status
        if (
            not force
            and status.last_attempted_at is not None
            and status.last_success_at is not None
            and _as_utc(status.last_attempted_at) > _as_utc(status.last_success_at)
            and now - _as_utc(status.last_attempted_at) < timedelta(minutes=5)
        ):
            return status

        attempted_at = _utcnow()
        status.enabled = True
        status.status = "updating"
        status.last_attempted_at = attempted_at
        status.last_error = None
        db.commit()
        try:
            domains = _download_openphish_feed()
        except SourceUnavailable as error:
            status.status = "error"
            status.last_error = str(error)
            db.commit()
            return status

        verified_at = _utcnow()
        expires_at = verified_at + OPENPHISH_REFRESH_INTERVAL
        db.query(ThreatIndicator).filter(ThreatIndicator.source == OPENPHISH_SOURCE).delete(
            synchronize_session=False
        )
        db.add_all(
            [
                ThreatIndicator(
                    domain=domain,
                    source=OPENPHISH_SOURCE,
                    threat_category="PHISHING",
                    evidence_status="source_url_host_match",
                    evidence_summary=(
                        "A phishing URL on this host appears in the community feed; "
                        "the URL path was discarded and domain-wide blocking is not permitted."
                    ),
                    verified_at=verified_at,
                    expires_at=expires_at,
                    block_permitted=False,
                )
                for domain in sorted(domains)
            ]
        )
        status.status = "available"
        status.last_success_at = verified_at
        status.last_error = None
        db.commit()
        db.refresh(status)
        return status


def _cache_lookup(
    db: Session,
    source: str,
    domain: str,
    now: datetime,
) -> ThreatLookupCache | None:
    cached = (
        db.query(ThreatLookupCache)
        .filter(ThreatLookupCache.source == source, ThreatLookupCache.domain == domain)
        .first()
    )
    if cached and _as_utc(cached.expires_at) > now:
        return cached
    return None


def _save_lookup(
    db: Session,
    *,
    source: str,
    domain: str,
    outcome: str,
    threat_category: str,
    evidence_status: str,
    evidence_summary: str,
    verified_at: datetime,
    expires_at: datetime,
    block_permitted: bool,
) -> ThreatLookupCache:
    cached = (
        db.query(ThreatLookupCache)
        .filter(ThreatLookupCache.source == source, ThreatLookupCache.domain == domain)
        .first()
    )
    if cached is None:
        cached = ThreatLookupCache(source=source, domain=domain)
        db.add(cached)
    cached.outcome = outcome
    cached.threat_category = threat_category
    cached.evidence_status = evidence_status
    cached.evidence_summary = evidence_summary
    cached.verified_at = verified_at
    cached.expires_at = expires_at
    cached.block_permitted = block_permitted
    db.commit()
    db.refresh(cached)
    return cached


def _parse_google_cache_duration(value: str | None) -> timedelta:
    if not value:
        return GOOGLE_NEGATIVE_CACHE_INTERVAL
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)s", value)
    if not match:
        return GOOGLE_NEGATIVE_CACHE_INTERVAL
    seconds = float(match.group(1))
    return timedelta(seconds=max(1, min(seconds, 24 * 60 * 60)))


def _lookup_google(domain: str, api_key: str) -> tuple[bool, str, timedelta]:
    payload = {
        "client": {
            "clientId": "trustguard-academic-project",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": f"https://{domain}/"}],
        },
    }
    try:
        response = httpx.post(
            GOOGLE_LOOKUP_URL,
            params={"key": api_key},
            json=payload,
            timeout=8.0,
        )
    except httpx.TimeoutException as error:
        raise SourceUnavailable(GOOGLE_SOURCE, "Safe Browsing lookup timed out.") from error
    except httpx.HTTPError as error:
        raise SourceUnavailable(GOOGLE_SOURCE, "Safe Browsing lookup failed.") from error
    if response.status_code != 200:
        raise SourceUnavailable(GOOGLE_SOURCE, f"Safe Browsing lookup returned HTTP {response.status_code}.")
    try:
        result = response.json()
    except (ValueError, json.JSONDecodeError) as error:
        raise SourceUnavailable(GOOGLE_SOURCE, "Safe Browsing returned an invalid response.") from error

    matches = result.get("matches", []) if isinstance(result, dict) else []
    if not isinstance(matches, list):
        raise SourceUnavailable(GOOGLE_SOURCE, "Safe Browsing returned an invalid match list.")
    valid_matches = [
        match for match in matches
        if isinstance(match, dict)
        and isinstance(match.get("threat"), dict)
        and match["threat"].get("url") == f"https://{domain}/"
    ]
    if valid_matches:
        match = valid_matches[0]
        category = str(match.get("threatType", "UNKNOWN"))
        cache_duration = _parse_google_cache_duration(match.get("cacheDuration"))
        return True, category, cache_duration
    return False, "UNKNOWN", GOOGLE_NEGATIVE_CACHE_INTERVAL


def _assess_google(db: Session, domain: str) -> dict:
    cached = _cache_lookup(db, GOOGLE_SOURCE, domain, _utcnow())
    if cached is not None:
        return {
            "source": GOOGLE_SOURCE,
            "status": "available",
            "outcome": cached.outcome,
            "category": cached.threat_category,
            "evidence_status": cached.evidence_status,
            "evidence": cached.evidence_summary,
            "verified_at": cached.verified_at,
            "block_permitted": cached.block_permitted,
        }

    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return {"source": GOOGLE_SOURCE, "status": "not_configured"}
    settings = _settings(db)
    if not settings.google_disclosure_acknowledged:
        return {"source": GOOGLE_SOURCE, "status": "awaiting_user_disclosure"}

    now = _utcnow()
    try:
        matched, category, cache_duration = _lookup_google(domain, api_key)
    except SourceUnavailable as error:
        _mark_source_error(db, GOOGLE_SOURCE, str(error))
        return {"source": GOOGLE_SOURCE, "status": "error", "error": str(error)}

    outcome = "UNCERTAIN" if matched else "LOW_RISK"
    evidence = (
        "Google Safe Browsing flagged the HTTPS origin URL as potentially risky. This is URL-level evidence; "
        "it does not authorize blocking the entire domain."
        if matched
        else "No match was returned for the HTTPS origin URL; this is not a guarantee of safety."
    )
    cached = _save_lookup(
        db,
        source=GOOGLE_SOURCE,
        domain=domain,
        outcome=outcome,
        threat_category=category,
        evidence_status="url_level_match" if matched else "origin_checked_no_match",
        evidence_summary=evidence,
        verified_at=now,
        expires_at=now + cache_duration,
        block_permitted=False,
    )
    _set_feed_status(
        db,
        GOOGLE_SOURCE,
        enabled=True,
        status="available",
        attempted_at=now,
        succeeded_at=now,
        error=None,
    )
    return {
        "source": GOOGLE_SOURCE,
        "status": "available",
        "outcome": cached.outcome,
        "category": cached.threat_category,
        "evidence_status": cached.evidence_status,
        "evidence": cached.evidence_summary,
        "verified_at": cached.verified_at,
        "block_permitted": cached.block_permitted,
    }


def _lookup_urlhaus(domain: str, auth_key: str) -> tuple[str, str, bool]:
    try:
        response = httpx.post(
            URLHAUS_HOST_URL,
            headers={"Auth-Key": auth_key},
            data={"host": domain},
            timeout=8.0,
        )
    except httpx.TimeoutException as error:
        raise SourceUnavailable(URLHAUS_SOURCE, "URLhaus host lookup timed out.") from error
    except httpx.HTTPError as error:
        raise SourceUnavailable(URLHAUS_SOURCE, "URLhaus host lookup failed.") from error
    if response.status_code != 200:
        raise SourceUnavailable(URLHAUS_SOURCE, f"URLhaus lookup returned HTTP {response.status_code}.")
    try:
        payload = response.json()
    except (ValueError, json.JSONDecodeError) as error:
        raise SourceUnavailable(URLHAUS_SOURCE, "URLhaus returned an invalid response.") from error
    if not isinstance(payload, dict):
        raise SourceUnavailable(URLHAUS_SOURCE, "URLhaus returned an invalid host record.")
    if payload.get("query_status") == "no_results":
        return "LOW_RISK", "UNKNOWN", False
    if payload.get("query_status") != "ok":
        raise SourceUnavailable(URLHAUS_SOURCE, "URLhaus did not return a successful host lookup.")
    try:
        returned_host = normalize_domain(str(payload.get("host", "")))
    except ValueError as error:
        raise SourceUnavailable(URLHAUS_SOURCE, "URLhaus returned an invalid host.") from error
    if returned_host != domain:
        raise SourceUnavailable(URLHAUS_SOURCE, "URLhaus returned a different host.")

    recent_online = False
    has_old_or_offline = False
    now = _utcnow()
    urls = payload.get("urls", [])
    if not isinstance(urls, list):
        raise SourceUnavailable(URLHAUS_SOURCE, "URLhaus returned an invalid URL list.")
    for item in urls:
        if not isinstance(item, dict) or item.get("threat") != "malware_download":
            continue
        if item.get("url_status") == "online":
            date_added = item.get("date_added")
            try:
                added = datetime.strptime(str(date_added), "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
            except ValueError:
                has_old_or_offline = True
                continue
            if timedelta(0) <= now - added <= URLHAUS_BLOCK_FRESHNESS:
                recent_online = True
            else:
                has_old_or_offline = True
        else:
            has_old_or_offline = True

    if recent_online:
        return (
            "CONFIRMED_MALICIOUS",
            "MALWARE",
            True,
        )
    try:
        has_observed_urls = int(payload.get("url_count", 0) or 0) > 0
    except (TypeError, ValueError):
        raise SourceUnavailable(URLHAUS_SOURCE, "URLhaus returned an invalid host record.")
    if has_old_or_offline or has_observed_urls:
        return "UNCERTAIN", "MALWARE", False
    return "LOW_RISK", "UNKNOWN", False


def _assess_urlhaus(db: Session, domain: str) -> dict:
    cached = _cache_lookup(db, URLHAUS_SOURCE, domain, _utcnow())
    if cached is not None:
        return {
            "source": URLHAUS_SOURCE,
            "status": "available",
            "outcome": cached.outcome,
            "category": cached.threat_category,
            "evidence_status": cached.evidence_status,
            "evidence": cached.evidence_summary,
            "verified_at": cached.verified_at,
            "block_permitted": cached.block_permitted,
        }

    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        return {"source": URLHAUS_SOURCE, "status": "not_configured"}
    now = _utcnow()
    try:
        outcome, category, block_permitted = _lookup_urlhaus(domain, auth_key)
    except SourceUnavailable as error:
        _mark_source_error(db, URLHAUS_SOURCE, str(error))
        return {"source": URLHAUS_SOURCE, "status": "error", "error": str(error)}

    evidence_status = (
        "recent_active_malware_url"
        if block_permitted
        else "host_lookup_no_recent_active_match"
        if outcome == "LOW_RISK"
        else "host_has_stale_or_inactive_malware_urls"
    )
    evidence = (
        "URLhaus reports a malware-distribution URL on this exact host as active and recently added."
        if block_permitted
        else "URLhaus returned no recent active malware URL for this host; this is not a guarantee of safety."
        if outcome == "LOW_RISK"
        else "URLhaus has older or inactive malware URL records for this host; automatic blocking is not permitted."
    )
    cached = _save_lookup(
        db,
        source=URLHAUS_SOURCE,
        domain=domain,
        outcome=outcome,
        threat_category=category,
        evidence_status=evidence_status,
        evidence_summary=evidence,
        verified_at=now,
        expires_at=now + URLHAUS_CACHE_INTERVAL,
        block_permitted=block_permitted,
    )
    _set_feed_status(
        db,
        URLHAUS_SOURCE,
        enabled=True,
        status="available",
        attempted_at=now,
        succeeded_at=now,
        error=None,
    )
    return {
        "source": URLHAUS_SOURCE,
        "status": "available",
        "outcome": cached.outcome,
        "category": cached.threat_category,
        "evidence_status": cached.evidence_status,
        "evidence": cached.evidence_summary,
        "verified_at": cached.verified_at,
        "block_permitted": cached.block_permitted,
    }


def _assess_openphish(db: Session, domain: str) -> dict:
    if not _env_enabled("TRUSTGUARD_OPENPHISH_ENABLED"):
        return {"source": OPENPHISH_SOURCE, "status": "not_configured"}
    status = refresh_openphish_feed(db)
    if status.status != "available" or status.last_success_at is None:
        return {
            "source": OPENPHISH_SOURCE,
            "status": "error",
            "error": status.last_error or "The community feed is not currently available.",
        }
    now = _utcnow()
    if now - _as_utc(status.last_success_at) >= OPENPHISH_REFRESH_INTERVAL:
        return {
            "source": OPENPHISH_SOURCE,
            "status": "error",
            "error": "The community feed is stale and must be refreshed.",
        }
    indicator = (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.source == OPENPHISH_SOURCE,
            ThreatIndicator.domain == domain,
            ThreatIndicator.expires_at > now,
        )
        .first()
    )
    if indicator is None:
        return {
            "source": OPENPHISH_SOURCE,
            "status": "available",
            "outcome": "LOW_RISK",
            "category": "UNKNOWN",
            "evidence_status": "feed_checked_no_host_match",
            "evidence": "No host match was found in the current community feed; this is not a guarantee of safety.",
            "verified_at": status.last_success_at,
            "block_permitted": False,
        }
    return {
        "source": OPENPHISH_SOURCE,
        "status": "available",
        "outcome": "UNCERTAIN",
        "category": "PHISHING",
        "evidence_status": indicator.evidence_status,
        "evidence": indicator.evidence_summary,
        "verified_at": indicator.verified_at,
        "block_permitted": False,
    }


def _piracy_observation(db: Session, domain: str, settings: ProtectionSettings) -> dict | None:
    entry = (
        db.query(PiracyDomain)
        .filter(
            PiracyDomain.domain == domain,
            PiracyDomain.classification_status == "confirmed",
        )
        .first()
    )
    if entry is None:
        return None
    reviewed_at = _as_utc(entry.reviewed_at)
    if _utcnow() - reviewed_at > PIRACY_REVIEW_FRESHNESS:
        return {
            "source": entry.source_name,
            "status": "stale",
            "outcome": "UNCERTAIN",
            "category": "PIRACY",
            "evidence_status": "review_expired",
            "evidence": "The piracy classification review is older than the allowed review period.",
            "verified_at": reviewed_at,
            "block_permitted": False,
        }
    if (
        settings.piracy_blocking_enabled
        and _env_enabled("TRUSTGUARD_PIRACY_POLICY_REVIEWED")
    ):
        return {
            "source": entry.source_name,
            "status": "available",
            "outcome": "CONFIRMED_PIRACY",
            "category": "PIRACY",
            "evidence_status": "documented_reviewed_classification",
            "evidence": entry.evidence,
            "verified_at": reviewed_at,
            "block_permitted": True,
        }
    return {
        "source": entry.source_name,
        "status": "available",
        "outcome": "UNCERTAIN",
        "category": "PIRACY",
        "evidence_status": "catalogue_entry_blocking_disabled",
        "evidence": "A reviewed catalogue entry exists, but automatic piracy blocking is disabled by policy.",
        "verified_at": reviewed_at,
        "block_permitted": False,
    }


def _record_protection_event(db: Session, result: dict) -> int | None:
    if result["decision"] == "LOW_RISK":
        return None
    now = _utcnow()
    existing = (
        db.query(ProtectionEvent)
        .filter(
            ProtectionEvent.domain == result["domain"],
            ProtectionEvent.assessment_decision == result["decision"],
            ProtectionEvent.created_at >= now - EVENT_DEDUP_INTERVAL,
        )
        .order_by(ProtectionEvent.created_at.desc(), ProtectionEvent.id.desc())
        .first()
    )
    if existing is not None:
        return existing.id

    event_type = {
        "CONFIRMED_MALICIOUS": "malicious_domain",
        "CONFIRMED_PIRACY": "piracy_classification",
        "UNCERTAIN": "warning",
        "SERVICE_UNAVAILABLE": "verification_unavailable",
    }.get(result["decision"], "warning")
    event = ProtectionEvent(
        domain=result["domain"],
        event_type=event_type,
        assessment_decision=result["decision"],
        threat_category=result["risk_category"],
        evidence_source=result["detection_source"],
        evidence_status=result["evidence_status"],
        explanation=result["explanation"],
        recommended_action=result["recommended_action"],
        blocking_action="eligible" if result["blocking_permitted"] else "none",
        feed_verification_status=result["feed_verification_status"],
        source_verified_at=result["source_verification_time"],
        created_at=now,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event.id


def assess_domain(db: Session, raw_domain: str) -> dict:
    domain = normalize_domain(raw_domain)
    settings = _settings(db)
    piracy = _piracy_observation(db, domain, settings)
    if piracy and piracy["outcome"] == "CONFIRMED_PIRACY":
        observations = [piracy]
    else:
        observations = [
            _assess_openphish(db, domain),
            _assess_google(db, domain),
            _assess_urlhaus(db, domain),
        ]
        if piracy is not None:
            observations.insert(0, piracy)

    active_observations = [
        observation for observation in observations
        if observation.get("status") == "available"
    ]
    configured_observations = [
        observation for observation in observations
        if observation.get("status") in {"available", "error"}
    ]
    matches = [
        observation for observation in active_observations
        if observation.get("outcome") in {"CONFIRMED_MALICIOUS", "CONFIRMED_PIRACY", "UNCERTAIN"}
    ]
    confirmed = [
        observation for observation in matches
        if observation.get("outcome") in {"CONFIRMED_MALICIOUS", "CONFIRMED_PIRACY"}
        and observation.get("block_permitted")
    ]

    if confirmed:
        observation = confirmed[0]
        decision = observation["outcome"]
        explanation = observation["evidence"]
        action = "TrustGuard will block this exact host on future navigations while the source evidence remains fresh."
        blocking_permitted = True
    elif matches:
        observation = matches[0]
        decision = "UNCERTAIN"
        explanation = observation["evidence"]
        action = "Use caution and verify the site independently. TrustGuard will not block this uncertain result."
        blocking_permitted = False
    elif configured_observations and any(item.get("status") == "error" for item in observations):
        observation = next(item for item in observations if item.get("status") == "error")
        decision = "UNCERTAIN"
        explanation = "Some configured verification sources are unavailable; the result is incomplete."
        action = "Proceed only if you trust the destination; verification is incomplete."
        blocking_permitted = False
    elif active_observations:
        observation = active_observations[0]
        decision = "LOW_RISK"
        explanation = "No known warning was returned by the currently available sources; this does not guarantee safety."
        action = "Navigation is allowed. No known warning was detected; the site is not guaranteed safe."
        blocking_permitted = False
    else:
        observation = next(
            (item for item in observations if item.get("status") == "error"),
            {"source": None, "category": "UNKNOWN", "evidence_status": "no_sources_available", "verified_at": None},
        )
        decision = "SERVICE_UNAVAILABLE"
        explanation = "No configured threat-verification source is currently available."
        action = "TrustGuard could not verify this domain. It is not marked safe and will not be automatically blocked."
        blocking_permitted = False

    source_statuses = [item.get("status") for item in observations]
    if decision == "SERVICE_UNAVAILABLE" or "error" in source_statuses:
        feed_status = "unavailable" if not active_observations else "partial"
    else:
        feed_status = "fresh"

    result = {
        "event_id": None,
        "domain": domain,
        "risk_category": observation.get("category", "UNKNOWN"),
        "decision": decision,
        "evidence_status": observation.get("evidence_status", "not_verified"),
        "detection_source": observation.get("source"),
        "source_verification_time": observation.get("verified_at"),
        "explanation": explanation,
        "recommended_action": action,
        "blocking_permitted": blocking_permitted,
        "feed_verification_status": feed_status,
        "recommended_alternatives": [],
        "alternatives_message": "No verified alternative is currently available.",
    }
    if decision == "CONFIRMED_PIRACY":
        category = "piracy"
        alternatives = (
            db.query(SafeAlternative)
            .filter(
                SafeAlternative.category == category,
                SafeAlternative.active.is_(True),
                SafeAlternative.approval_status == "approved",
                SafeAlternative.reason != "",
                SafeAlternative.verified_at >= _utcnow() - timedelta(days=180),
            )
            .all()
        )
        result["recommended_alternatives"] = [
            f"{item.service_name} ({item.domain}; source: {item.source_name})"
            for item in alternatives
        ]
        if result["recommended_alternatives"]:
            result["alternatives_message"] = "Alternatives are listed only when a current verification source is recorded."

    result["event_id"] = _record_protection_event(db, result)
    return result


def get_blocked_domains(db: Session) -> list[dict]:
    now = _utcnow()
    rows = (
        db.query(ThreatLookupCache)
        .filter(
            ThreatLookupCache.outcome == "CONFIRMED_MALICIOUS",
            ThreatLookupCache.block_permitted.is_(True),
            ThreatLookupCache.expires_at > now,
        )
        .all()
    )
    blocked = [
        {
            "domain": row.domain,
            "threat_category": row.threat_category,
            "source": row.source,
            "evidence_status": row.evidence_status,
            "verified_at": row.verified_at,
            "expires_at": row.expires_at,
        }
        for row in rows
    ]
    settings = _settings(db)
    if settings.piracy_blocking_enabled and _env_enabled("TRUSTGUARD_PIRACY_POLICY_REVIEWED"):
        piracy_rows = (
            db.query(PiracyDomain)
            .filter(
                PiracyDomain.classification_status == "confirmed",
                PiracyDomain.reviewed_at >= now - PIRACY_REVIEW_FRESHNESS,
            )
            .all()
        )
        blocked.extend(
            {
                "domain": row.domain,
                "threat_category": "PIRACY",
                "source": row.source_name,
                "evidence_status": "documented_reviewed_classification",
                "verified_at": row.reviewed_at,
                "expires_at": _as_utc(row.reviewed_at) + PIRACY_REVIEW_FRESHNESS,
            }
            for row in piracy_rows
        )
    deduplicated = {item["domain"]: item for item in blocked}
    return sorted(deduplicated.values(), key=lambda item: item["domain"])


def get_source_statuses(db: Session) -> list[dict]:
    configurations = {item["source"]: item for item in _provider_configurations(db)}
    now = _utcnow()
    results = []
    for source, configuration in configurations.items():
        status = _feed_status(db, source)
        value = status.status
        if not configuration["enabled"] and value not in {"awaiting_user_disclosure"}:
            value = "not_configured"
        elif configuration["enabled"] and status.last_success_at is None and value not in {"error", "updating"}:
            value = "not_checked"
        elif source == OPENPHISH_SOURCE and status.last_success_at is not None:
            if now - _as_utc(status.last_success_at) >= OPENPHISH_REFRESH_INTERVAL:
                value = "stale"
        elif source == URLHAUS_SOURCE and status.last_success_at is not None:
            if now - _as_utc(status.last_success_at) >= URLHAUS_CACHE_INTERVAL:
                value = "not_checked"
        elif source == GOOGLE_SOURCE and status.last_success_at is not None:
            if now - _as_utc(status.last_success_at) >= timedelta(minutes=10):
                value = "not_checked"
        results.append(
            {
                "source": source,
                "enabled": bool(configuration["enabled"]),
                "status": value,
                "last_attempted_at": status.last_attempted_at,
                "last_success_at": status.last_success_at,
                "last_error": status.last_error,
            }
        )
    return results


def get_protection_status(db: Session) -> dict:
    now = _utcnow()
    heartbeat = db.query(ProtectionHeartbeat).filter(ProtectionHeartbeat.id == 1).first()
    monitoring_active = (
        heartbeat is not None
        and now - _as_utc(heartbeat.last_seen_at) <= timedelta(minutes=3)
    )
    sources = get_source_statuses(db)
    source_active = any(item["enabled"] and item["status"] == "available" for item in sources)
    any_source_enabled = any(item["enabled"] for item in sources)
    has_source_error = any(item["enabled"] and item["status"] in {"error", "stale"} for item in sources)
    protection_status = "Inactive"
    if monitoring_active:
        if not any_source_enabled:
            protection_status = "Unavailable"
        elif source_active and not heartbeat.sync_error and not has_source_error:
            protection_status = "Active"
        else:
            protection_status = "Warning"
    settings = _settings(db)
    last_updates = [
        _as_utc(item["last_success_at"])
        for item in sources
        if item["last_success_at"] is not None
    ]
    cutoff = now - timedelta(hours=24)
    uncertain_count = (
        db.query(func.count(ProtectionEvent.id))
        .filter(
            ProtectionEvent.assessment_decision.in_(["UNCERTAIN", "SERVICE_UNAVAILABLE"]),
            ProtectionEvent.created_at >= cutoff,
        )
        .scalar()
        or 0
    )
    piracy_count = (
        db.query(func.count(ProtectionEvent.id))
        .filter(
            ProtectionEvent.assessment_decision == "CONFIRMED_PIRACY",
            ProtectionEvent.created_at >= cutoff,
        )
        .scalar()
        or 0
    )
    return {
        "protection_status": protection_status,
        "background_monitoring_status": "Active" if monitoring_active else "Inactive",
        "rule_sync_status": (
            "Error" if monitoring_active and heartbeat.sync_error
            else "Current" if monitoring_active
            else "Unavailable"
        ),
        "extension_last_seen_at": heartbeat.last_seen_at if heartbeat else None,
        "blocked_domains_count": heartbeat.rule_count if monitoring_active else 0,
        "uncertain_warnings": uncertain_count,
        "piracy_classifications": piracy_count,
        "last_feed_update": max(last_updates) if last_updates else None,
        "piracy_blocking_enabled": settings.piracy_blocking_enabled,
        "google_disclosure_acknowledged": settings.google_disclosure_acknowledged,
        "sources": sources,
        "limitations": [
            "TrustGuard checks configured threat sources only; no source is complete or error-free.",
            "Unknown or unavailable results are not classified as safe.",
            "Navigation checks occur after a new page commits; only previously synchronized rules can block before its first request.",
            "Website content, passwords, forms, cookies, and full navigation URLs are not collected by background checks.",
        ],
    }


def update_protection_settings(
    db: Session,
    google_disclosure_acknowledged: bool | None,
    piracy_blocking_enabled: bool | None,
) -> ProtectionSettings:
    if google_disclosure_acknowledged is None and piracy_blocking_enabled is None:
        raise ValueError("At least one protection setting must be supplied.")
    settings = _settings(db)
    if google_disclosure_acknowledged is not None:
        if google_disclosure_acknowledged and not os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip():
            raise ValueError("Set GOOGLE_SAFE_BROWSING_API_KEY on the backend before enabling Google Safe Browsing.")
        settings.google_disclosure_acknowledged = google_disclosure_acknowledged
    if piracy_blocking_enabled is not None:
        if piracy_blocking_enabled:
            if not _env_enabled("TRUSTGUARD_PIRACY_POLICY_REVIEWED"):
                raise ValueError("Piracy blocking requires TRUSTGUARD_PIRACY_POLICY_REVIEWED=true after legal review.")
            if not piracy_blocking_available(db):
                raise ValueError("Piracy blocking requires a current, documented catalogue entry.")
        settings.piracy_blocking_enabled = piracy_blocking_enabled
    settings.updated_at = _utcnow()
    db.commit()
    db.refresh(settings)
    return settings


def record_piracy_catalogue_entry(db: Session, entry_data: dict) -> PiracyDomain:
    if not _env_enabled("TRUSTGUARD_PIRACY_POLICY_REVIEWED"):
        raise ValueError("Piracy catalogue updates require TRUSTGUARD_PIRACY_POLICY_REVIEWED=true after legal review.")
    domain = normalize_domain(entry_data["domain"])
    source_url = entry_data["source_url"].strip()
    parsed_source = urlsplit(source_url)
    if parsed_source.scheme != "https" or not parsed_source.hostname:
        raise ValueError("The evidence source must be an HTTPS URL.")
    reviewed_at = _as_utc(entry_data["reviewed_at"])
    if reviewed_at > _utcnow() or _utcnow() - reviewed_at > PIRACY_REVIEW_FRESHNESS:
        raise ValueError("The catalogue review must be current and no more than 90 days old.")
    existing = db.query(PiracyDomain).filter(PiracyDomain.domain == domain).first()
    if existing is not None:
        raise ValueError("This domain already has a catalogue entry.")
    entry = PiracyDomain(
        domain=domain,
        source_name=entry_data["source_name"].strip(),
        source_url=source_url,
        evidence=entry_data["evidence"].strip(),
        classification_status="confirmed",
        reviewed_at=reviewed_at,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def record_extension_heartbeat(db: Session, extension_version: str, rule_count: int, sync_error: str | None) -> None:
    heartbeat = db.query(ProtectionHeartbeat).filter(ProtectionHeartbeat.id == 1).first()
    if heartbeat is None:
        heartbeat = ProtectionHeartbeat(id=1, last_seen_at=_utcnow(), extension_version=extension_version)
        db.add(heartbeat)
    heartbeat.last_seen_at = _utcnow()
    heartbeat.extension_version = extension_version
    heartbeat.rule_count = rule_count
    heartbeat.sync_error = sync_error
    db.commit()
