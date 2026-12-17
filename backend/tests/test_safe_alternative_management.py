import os
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import SafeAlternative, SafeAlternativeAuditLog, SafeAlternativeProposal
from app.safe_alternative_service import _validated_submission
from app.schemas import SafeAlternativeSubmission


class SafeAlternativeManagementApiTests(unittest.TestCase):
    def setUp(self):
        import app.main as main

        self.main = main
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=self.engine)
        self.session_factory = sessionmaker(bind=self.engine)

        def override_db():
            db = self.session_factory()
            try:
                yield db
            finally:
                db.close()

        self.main.app.dependency_overrides[self.main.get_db] = override_db
        self.environment = patch.dict(
            os.environ,
            {
                "TRUSTGUARD_OIDC_ISSUER": "",
                "TRUSTGUARD_OIDC_AUDIENCE": "",
                "TRUSTGUARD_REVIEWER_SUBJECTS": "",
            },
        )
        self.environment.start()

    def tearDown(self):
        self.environment.stop()
        self.main.app.dependency_overrides.clear()
        self.engine.dispose()

    def test_management_api_fails_closed_without_authentication(self):
        with patch.object(self.main, "engine", self.engine), TestClient(self.main.app) as client:
            response = client.get("/api/admin/safe-alternatives")
            self.assertEqual(response.status_code, 401)

            response = client.post(
                "/api/admin/safe-alternatives",
                headers={"Authorization": "Bearer token"},
                json={
                    "category": "piracy",
                    "service_name": "Review fixture",
                    "domain": "candidate.invalid",
                    "reason": "An isolated validation fixture.",
                    "source_name": "Test fixture",
                    "source_url": "https://source.invalid/review",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                },
            )
            self.assertEqual(response.status_code, 503)
            db = self.session_factory()
            self.assertEqual(db.query(SafeAlternative).count(), 0)
            db.close()

    def test_public_recommendations_exclude_unapproved_entries(self):
        db = self.session_factory()
        db.add(
            SafeAlternative(
                category="piracy",
                service_name="Pending test entry",
                domain="candidate.invalid",
                reason="Isolated pending fixture.",
                source_name="Test fixture",
                source_url="https://source.invalid/review",
                verified_at=datetime.now(timezone.utc),
                active=True,
                approval_status="proposed",
            )
        )
        db.commit()
        db.close()

        with patch.object(self.main, "engine", self.engine), TestClient(self.main.app) as client:
            response = client.get("/api/protection/alternatives", params={"category": "piracy"})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), [])

    def test_invalid_or_client_verified_submission_is_rejected(self):
        payload = {
            "category": "piracy",
            "service_name": "Review fixture",
            "domain": "candidate.invalid",
            "reason": "An isolated validation fixture.",
            "source_name": "Test fixture",
            "source_url": "https://source.invalid/review",
            "verified_at": datetime.now(timezone.utc).isoformat(),
        }
        with self.assertRaises(ValueError):
            SafeAlternativeSubmission.model_validate({**payload, "verified": True})

        naive_payload = {**payload, "verified_at": datetime.now().isoformat()}
        with self.assertRaises(ValueError):
            SafeAlternativeSubmission.model_validate(naive_payload)

        submission = SafeAlternativeSubmission.model_validate(payload)
        with self.assertRaisesRegex(ValueError, "Reserved or non-public domains"):
            _validated_submission(submission)

    def test_google_discovery_uses_the_pinned_jwks_uri(self):
        from app.auth import GOOGLE_JWKS_URI, GOOGLE_OIDC_ISSUER, _jwks_client

        response = SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "issuer": GOOGLE_OIDC_ISSUER,
                "jwks_uri": GOOGLE_JWKS_URI,
            },
        )
        _jwks_client.cache_clear()
        try:
            with patch("app.auth.httpx.get", return_value=response) as discovery, patch(
                "app.auth.PyJWKClient"
            ) as client_constructor:
                client = _jwks_client(GOOGLE_OIDC_ISSUER)
            discovery.assert_called_once_with(
                "https://accounts.google.com/.well-known/openid-configuration",
                timeout=5.0,
            )
            client_constructor.assert_called_once_with(
                GOOGLE_JWKS_URI,
                cache_jwk_set=True,
                lifespan=300,
            )
            self.assertIs(client, client_constructor.return_value)
        finally:
            _jwks_client.cache_clear()

    def test_google_id_token_signature_audience_issuer_and_subject_allowlist(self):
        from app.auth import GOOGLE_OIDC_ISSUER, ReviewerIdentity, get_authorized_reviewer
        from fastapi.security import HTTPAuthorizationCredentials

        signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = signing_key.public_key()
        now = datetime.now(timezone.utc)
        client_id = "trustguard-test-client.apps.googleusercontent.com"

        def token_for(
            subject,
            audience=client_id,
            issuer=GOOGLE_OIDC_ISSUER,
            key=signing_key,
            expiry=None,
        ):
            return jwt.encode(
                {
                    "iss": issuer,
                    "aud": audience,
                    "sub": subject,
                    "iat": now,
                    "exp": expiry or now + timedelta(minutes=5),
                },
                key,
                algorithm="RS256",
            )

        key_client = SimpleNamespace(
            get_signing_key_from_jwt=lambda _token: SimpleNamespace(key=public_key)
        )
        environment = patch.dict(
            os.environ,
            {
                "TRUSTGUARD_OIDC_ISSUER": GOOGLE_OIDC_ISSUER,
                "TRUSTGUARD_OIDC_AUDIENCE": client_id,
                "TRUSTGUARD_REVIEWER_SUBJECTS": "authorized-reviewer",
            },
        )
        credentials = lambda token: HTTPAuthorizationCredentials(
            scheme="Bearer",
            credentials=token,
        )
        with environment, patch("app.auth._jwks_client", return_value=key_client):
            identity = get_authorized_reviewer(credentials(token_for("authorized-reviewer")))
            self.assertEqual(identity, ReviewerIdentity(subject="authorized-reviewer"))

            wrong_audience = token_for("authorized-reviewer", audience="another-client")
            with self.assertRaises(HTTPException) as context:
                get_authorized_reviewer(credentials(wrong_audience))
            self.assertEqual(getattr(context.exception, "status_code", None), 401)

            wrong_issuer = token_for("authorized-reviewer", issuer="https://accounts.example.com")
            with self.assertRaises(HTTPException) as context:
                get_authorized_reviewer(credentials(wrong_issuer))
            self.assertEqual(getattr(context.exception, "status_code", None), 401)

            expired = token_for(
                "authorized-reviewer",
                expiry=now - timedelta(minutes=1),
            )
            with self.assertRaises(HTTPException) as context:
                get_authorized_reviewer(credentials(expired))
            self.assertEqual(getattr(context.exception, "status_code", None), 401)

            invalid_signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            invalid_signature = token_for("authorized-reviewer", key=invalid_signing_key)
            with self.assertRaises(HTTPException) as context:
                get_authorized_reviewer(credentials(invalid_signature))
            self.assertEqual(getattr(context.exception, "status_code", None), 401)

            with self.assertRaises(HTTPException) as context:
                get_authorized_reviewer(credentials(token_for("ordinary-user")))
            self.assertEqual(getattr(context.exception, "status_code", None), 403)
            malformed = HTTPAuthorizationCredentials(scheme="Bearer", credentials="not-a-jwt")
            with self.assertRaises(HTTPException) as context:
                get_authorized_reviewer(malformed)
            self.assertEqual(getattr(context.exception, "status_code", None), 401)

    def test_proposer_cannot_approve_but_different_authorized_reviewer_can(self):
        import app.safe_alternative_service as service
        from app.auth import GOOGLE_OIDC_ISSUER

        db = self.session_factory()
        proposal = SafeAlternativeProposal(
            status="pending",
            category="piracy",
            service_name="Isolated review fixture",
            domain="candidate.invalid",
            reason="Isolated test data only.",
            source_name="Test fixture",
            source_url="https://source.invalid/review",
            verified_at=datetime.now(timezone.utc),
            proposed_by="reviewer-one",
        )
        db.add(proposal)
        db.commit()
        proposal_id = proposal.id
        fields = {
            "category": "piracy",
            "service_name": "Isolated review fixture",
            "domain": "candidate.invalid",
            "reason": "Isolated test data only.",
            "source_name": "Test fixture",
            "source_url": "https://source.invalid/review",
            "verified_at": datetime.now(timezone.utc),
        }
        db.close()

        import app.auth as auth

        signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        client_id = "trustguard-test-client.apps.googleusercontent.com"

        def authorization(subject):
            token = jwt.encode(
                {
                    "iss": GOOGLE_OIDC_ISSUER,
                    "aud": client_id,
                    "sub": subject,
                    "iat": now,
                    "exp": now + timedelta(minutes=5),
                },
                signing_key,
                algorithm="RS256",
            )
            return {"Authorization": f"Bearer {token}"}

        key_client = SimpleNamespace(
            get_signing_key_from_jwt=lambda _token: SimpleNamespace(key=signing_key.public_key())
        )
        with (
            patch.object(self.main, "engine", self.engine),
            patch.dict(
                os.environ,
                {
                    "TRUSTGUARD_OIDC_ISSUER": GOOGLE_OIDC_ISSUER,
                    "TRUSTGUARD_OIDC_AUDIENCE": client_id,
                    "TRUSTGUARD_REVIEWER_SUBJECTS": "reviewer-one,reviewer-two",
                },
            ),
            patch.object(auth, "_jwks_client", return_value=key_client),
            patch.object(service, "_validated_submission", return_value=fields),
            TestClient(self.main.app) as client,
        ):
            approve_url = f"/api/admin/safe-alternatives/proposals/{proposal_id}/approve"
            self_approval = client.post(approve_url, headers=authorization("reviewer-one"), json={})
            self.assertEqual(self_approval.status_code, 409)

            pending_db = self.session_factory()
            self.assertEqual(pending_db.query(SafeAlternativeProposal).one().status, "pending")
            self.assertEqual(pending_db.query(SafeAlternative).count(), 0)
            pending_db.close()

            approval = client.post(approve_url, headers=authorization("reviewer-two"), json={})

        self.assertEqual(approval.status_code, 200)
        self.assertEqual(approval.json()["reviewer_subject"], "reviewer-two")
        self.assertEqual(approval.json()["approval_status"], "approved")
        self.assertTrue(approval.json()["active"])
        audit_db = self.session_factory()
        audit = audit_db.query(SafeAlternativeAuditLog).one()
        self.assertEqual(audit.actor_subject, "reviewer-two")
        audit_db.close()


if __name__ == "__main__":
    unittest.main()
