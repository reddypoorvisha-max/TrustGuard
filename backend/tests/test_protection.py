import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import (
    PiracyDomain,
    ProtectionEvent,
    ProtectionSettings,
    ThreatIndicator,
    WebsiteScan,
)
from app.protection_service import (
    OPENPHISH_SOURCE,
    URLHAUS_HOST_URL,
    SourceUnavailable,
    _lookup_google,
    _lookup_urlhaus,
    _parse_openphish_feed,
    assess_domain,
    normalize_domain,
    refresh_openphish_feed,
)


class ProtectionServiceTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=self.engine)
        self.session_factory = sessionmaker(bind=self.engine)
        self.db = self.session_factory()
        self.provider_environment = patch.dict(
            os.environ,
            {
                "TRUSTGUARD_OPENPHISH_ENABLED": "false",
                "GOOGLE_SAFE_BROWSING_API_KEY": "",
                "URLHAUS_AUTH_KEY": "",
                "TRUSTGUARD_PIRACY_POLICY_REVIEWED": "false",
            },
        )
        self.provider_environment.start()

    def tearDown(self):
        self.provider_environment.stop()
        self.db.close()
        self.engine.dispose()

    def test_domain_normalization_handles_idn_and_rejects_local_or_full_urls(self):
        self.assertEqual(normalize_domain("BÜCHER.example."), "xn--bcher-kva.example")
        for value in ("localhost", "127.0.0.1", "example.com/path", "user@example.com"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_domain(value)

    def test_openphish_parser_discards_paths_and_query_strings(self):
        hosts = _parse_openphish_feed(
            b"https://xn--bcher-kva.example/login?token=not-stored\n"
            b"javascript:alert(1)\n"
            b"# comment\n"
        )
        self.assertEqual(hosts, {"xn--bcher-kva.example"})

    def test_openphish_refresh_records_only_hosts_and_respects_twelve_hour_schedule(self):
        self.provider_environment.stop()
        self.provider_environment = patch.dict(
            os.environ,
            {
                "TRUSTGUARD_OPENPHISH_ENABLED": "true",
                "GOOGLE_SAFE_BROWSING_API_KEY": "",
                "URLHAUS_AUTH_KEY": "",
                "TRUSTGUARD_PIRACY_POLICY_REVIEWED": "false",
            },
        )
        self.provider_environment.start()
        with patch(
            "app.protection_service._download_openphish_feed",
            return_value={"example.invalid"},
        ) as download:
            first = refresh_openphish_feed(self.db)
            second = refresh_openphish_feed(self.db)

        self.assertEqual(first.status, "available")
        self.assertEqual(second.status, "available")
        download.assert_called_once()
        indicator = self.db.query(ThreatIndicator).one()
        self.assertEqual(indicator.domain, "example.invalid")
        self.assertFalse(indicator.block_permitted)
        self.assertNotIn("/", indicator.evidence_summary)

    def test_openphish_failure_is_recorded_and_not_reported_as_available(self):
        self.provider_environment.stop()
        self.provider_environment = patch.dict(
            os.environ,
            {
                "TRUSTGUARD_OPENPHISH_ENABLED": "true",
                "GOOGLE_SAFE_BROWSING_API_KEY": "",
                "URLHAUS_AUTH_KEY": "",
                "TRUSTGUARD_PIRACY_POLICY_REVIEWED": "false",
            },
        )
        self.provider_environment.start()
        with patch(
            "app.protection_service._download_openphish_feed",
            side_effect=SourceUnavailable(OPENPHISH_SOURCE, "feed request timed out"),
        ):
            status = refresh_openphish_feed(self.db)

        self.assertEqual(status.status, "error")
        self.assertIn("timed out", status.last_error)

    def test_unconfigured_sources_return_unavailable_and_only_store_domain(self):
        result = assess_domain(self.db, "Example.Invalid")

        self.assertEqual(result["decision"], "SERVICE_UNAVAILABLE")
        event = self.db.query(ProtectionEvent).one()
        self.assertEqual(event.domain, "example.invalid")
        self.assertNotIn("/", event.domain)
        self.assertNotIn("?", event.domain)

    def test_low_risk_means_sources_returned_no_known_match_and_is_not_saved_as_history(self):
        no_match = {
            "source": OPENPHISH_SOURCE,
            "status": "available",
            "outcome": "LOW_RISK",
            "category": "UNKNOWN",
            "evidence_status": "feed_checked_no_host_match",
            "evidence": "No host match was found.",
            "verified_at": datetime.now(timezone.utc),
            "block_permitted": False,
        }
        with patch("app.protection_service._assess_openphish", return_value=no_match):
            result = assess_domain(self.db, "example.invalid")

        self.assertEqual(result["decision"], "LOW_RISK")
        self.assertFalse(result["blocking_permitted"])
        self.assertEqual(self.db.query(ProtectionEvent).count(), 0)

    def test_confirmed_fresh_malware_result_is_block_eligible(self):
        confirmed = {
            "source": "URLhaus Community API",
            "status": "available",
            "outcome": "CONFIRMED_MALICIOUS",
            "category": "MALWARE",
            "evidence_status": "recent_active_malware_url",
            "evidence": "Active malware URL on the exact host.",
            "verified_at": datetime.now(timezone.utc),
            "block_permitted": True,
        }
        with patch("app.protection_service._assess_urlhaus", return_value=confirmed):
            result = assess_domain(self.db, "example.invalid")

        self.assertEqual(result["decision"], "CONFIRMED_MALICIOUS")
        self.assertTrue(result["blocking_permitted"])
        self.assertEqual(self.db.query(ProtectionEvent).one().blocking_action, "eligible")

    def test_uncertain_match_never_becomes_a_block_rule(self):
        uncertain = {
            "source": OPENPHISH_SOURCE,
            "status": "available",
            "outcome": "UNCERTAIN",
            "category": "PHISHING",
            "evidence_status": "source_url_host_match",
            "evidence": "Only a URL on the host was listed.",
            "verified_at": datetime.now(timezone.utc),
            "block_permitted": False,
        }
        with patch("app.protection_service._assess_openphish", return_value=uncertain):
            result = assess_domain(self.db, "example.invalid")

        self.assertEqual(result["decision"], "UNCERTAIN")
        self.assertFalse(result["blocking_permitted"])

    def test_repeated_uncertain_assessments_are_deduplicated(self):
        uncertain = {
            "source": OPENPHISH_SOURCE,
            "status": "available",
            "outcome": "UNCERTAIN",
            "category": "PHISHING",
            "evidence_status": "source_url_host_match",
            "evidence": "Only a URL on the host was listed.",
            "verified_at": datetime.now(timezone.utc),
            "block_permitted": False,
        }
        with patch("app.protection_service._assess_openphish", return_value=uncertain):
            first = assess_domain(self.db, "example.invalid")
            second = assess_domain(self.db, "example.invalid")

        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual(self.db.query(ProtectionEvent).count(), 1)

    def test_piracy_catalogue_requires_gate_and_current_documented_entry(self):
        self.db.add(
            PiracyDomain(
                domain="example.invalid",
                source_name="Reviewed source",
                source_url="https://example.invalid/evidence",
                evidence="A documented review record used only in this isolated test.",
                classification_status="confirmed",
                reviewed_at=datetime.now(timezone.utc),
            )
        )
        self.db.commit()

        result = assess_domain(self.db, "example.invalid")

        self.assertEqual(result["decision"], "UNCERTAIN")
        self.assertEqual(result["risk_category"], "PIRACY")
        self.assertFalse(result["blocking_permitted"])
        self.assertEqual(result["recommended_alternatives"], [])

    def test_explicitly_reviewed_piracy_policy_can_block_only_catalogued_entry(self):
        self.provider_environment.stop()
        self.provider_environment = patch.dict(
            os.environ,
            {
                "TRUSTGUARD_OPENPHISH_ENABLED": "false",
                "GOOGLE_SAFE_BROWSING_API_KEY": "",
                "URLHAUS_AUTH_KEY": "",
                "TRUSTGUARD_PIRACY_POLICY_REVIEWED": "true",
            },
        )
        self.provider_environment.start()
        self.db.add(
            ProtectionSettings(
                id=1,
                google_disclosure_acknowledged=False,
                piracy_blocking_enabled=True,
            )
        )
        self.db.add(
            PiracyDomain(
                domain="example.invalid",
                source_name="Reviewed source",
                source_url="https://example.invalid/evidence",
                evidence="A documented review record used only in this isolated test.",
                classification_status="confirmed",
                reviewed_at=datetime.now(timezone.utc),
            )
        )
        self.db.commit()

        result = assess_domain(self.db, "example.invalid")

        self.assertEqual(result["decision"], "CONFIRMED_PIRACY")
        self.assertTrue(result["blocking_permitted"])

    def test_urlhaus_requires_online_recent_host_evidence(self):
        now = datetime.now(timezone.utc)

        class FakeResponse:
            status_code = 200

            @staticmethod
            def json():
                return {
                    "query_status": "ok",
                    "host": "example.invalid",
                    "url_count": "1",
                    "urls": [
                        {
                            "threat": "malware_download",
                            "url_status": "online",
                            "date_added": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
                        }
                    ],
                }

        with patch("app.protection_service.httpx.post", return_value=FakeResponse()) as post:
            outcome, category, blockable = _lookup_urlhaus("example.invalid", "test-key")

        self.assertEqual((outcome, category, blockable), ("CONFIRMED_MALICIOUS", "MALWARE", True))
        post.assert_called_once()
        self.assertEqual(post.call_args.args[0], URLHAUS_HOST_URL)
        self.assertEqual(post.call_args.kwargs["data"], {"host": "example.invalid"})

    def test_urlhaus_does_not_block_old_or_offline_evidence(self):
        old_date = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S UTC")

        class FakeResponse:
            status_code = 200

            @staticmethod
            def json():
                return {
                    "query_status": "ok",
                    "host": "example.invalid",
                    "url_count": "1",
                    "urls": [
                        {
                            "threat": "malware_download",
                            "url_status": "offline",
                            "date_added": old_date,
                        }
                    ],
                }

        with patch("app.protection_service.httpx.post", return_value=FakeResponse()):
            outcome, _category, blockable = _lookup_urlhaus("example.invalid", "test-key")
        self.assertEqual(outcome, "UNCERTAIN")
        self.assertFalse(blockable)

    def test_google_adapter_sends_only_origin_root(self):
        class FakeResponse:
            status_code = 200

            @staticmethod
            def json():
                return {}

        with patch("app.protection_service.httpx.post", return_value=FakeResponse()) as post:
            matched, _category, _ttl = _lookup_google("example.invalid", "test-key")

        self.assertFalse(matched)
        self.assertEqual(
            post.call_args.kwargs["json"]["threatInfo"]["threatEntries"],
            [{"url": "https://example.invalid/"}],
        )
        self.assertEqual(post.call_args.kwargs["params"], {"key": "test-key"})


class ProtectionApiTests(unittest.TestCase):
    def test_protection_endpoints_use_isolated_database_and_preserve_decision_shapes(self):
        import app.main as main

        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=engine)
        test_session = sessionmaker(bind=engine)
        existing_session = test_session()
        existing_session.add(
            WebsiteScan(
                url="https://existing.invalid/",
                domain="existing.invalid",
                risk_level="Low",
                scan_status="completed",
                detected_reason="Existing history row.",
            )
        )
        existing_session.commit()
        existing_session.close()
        Base.metadata.create_all(bind=engine)
        existing_session = test_session()
        self.assertEqual(existing_session.query(WebsiteScan).count(), 1)
        existing_session.close()

        def override_db():
            db = test_session()
            try:
                yield db
            finally:
                db.close()

        main.app.dependency_overrides[main.get_db] = override_db
        environment = patch.dict(
            os.environ,
            {
                "TRUSTGUARD_OPENPHISH_ENABLED": "false",
                "GOOGLE_SAFE_BROWSING_API_KEY": "",
                "URLHAUS_AUTH_KEY": "",
                "TRUSTGUARD_PIRACY_POLICY_REVIEWED": "false",
            },
        )
        environment.start()
        try:
            with patch.object(main, "engine", engine):
                with TestClient(main.app) as client:
                    dashboard = client.get("/api/dashboard/stats")
                    self.assertEqual(dashboard.status_code, 200)
                    self.assertEqual(dashboard.json()["websites_checked"], 1)
                    self.assertEqual(dashboard.json()["protection_status"], "Inactive")

                    response = client.post(
                        "/api/protection/assess",
                        json={"domain": "example.invalid"},
                    )
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.json()["decision"], "SERVICE_UNAVAILABLE")
                    self.assertEqual(response.json()["domain"], "example.invalid")
                    self.assertFalse(response.json()["blocking_permitted"])
                    invalid = client.post(
                        "/api/protection/assess",
                        json={"domain": "https://example.invalid/path?secret=1"},
                    )
                    self.assertEqual(invalid.status_code, 400)

                    events = client.get("/api/protection/events")
                    self.assertEqual(events.status_code, 200)
                    self.assertEqual(len(events.json()), 1)
                    self.assertEqual(
                        client.post(
                            f"/api/protection/events/{events.json()[0]['id']}/rule-status",
                            json={"installed": True},
                        ).status_code,
                        409,
                    )

                    event_db = test_session()
                    confirmed = ProtectionEvent(
                        domain="confirmed.invalid",
                        event_type="malicious_domain",
                        assessment_decision="CONFIRMED_MALICIOUS",
                        threat_category="MALWARE",
                        evidence_source="URLhaus Community API",
                        evidence_status="recent_active_malware_url",
                        explanation="Test evidence in isolated database.",
                        recommended_action="Block the exact host.",
                        blocking_action="eligible",
                        feed_verification_status="fresh",
                        source_verified_at=datetime.now(timezone.utc),
                    )
                    event_db.add(confirmed)
                    event_db.commit()
                    confirmed_id = confirmed.id
                    event_db.close()
                    rule_status = client.post(
                        f"/api/protection/events/{confirmed_id}/rule-status",
                        json={"installed": True},
                    )
                    self.assertEqual(rule_status.status_code, 200)
                    self.assertEqual(rule_status.json()["blocking_action"], "rule_installed")

                    blocked = client.get("/api/protection/blocked-domains")
                    self.assertEqual(blocked.status_code, 200)
                    self.assertEqual(blocked.json(), [])

                    status = client.get("/api/protection/status")
                    self.assertEqual(status.status_code, 200)
                    self.assertEqual(status.json()["background_monitoring_status"], "Inactive")
                    self.assertEqual(status.json()["protection_status"], "Inactive")
        finally:
            environment.stop()
            main.app.dependency_overrides.clear()
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
