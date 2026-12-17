import logging
import os
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlsplit

import httpx
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient
from jwt.exceptions import PyJWKClientConnectionError, PyJWKClientError

logger = logging.getLogger(__name__)
bearer_scheme = HTTPBearer(auto_error=False)
GOOGLE_OIDC_ISSUER = "https://accounts.google.com"
GOOGLE_JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs"
ALLOWED_ALGORITHMS = ("RS256",)


@dataclass(frozen=True)
class ReviewerIdentity:
    subject: str


@lru_cache(maxsize=8)
def _jwks_client(issuer: str) -> PyJWKClient:
    if issuer != GOOGLE_OIDC_ISSUER:
        raise ValueError("The configured issuer is not the trusted Google OIDC issuer.")

    discovery_url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
    response = httpx.get(discovery_url, timeout=5.0)
    response.raise_for_status()
    metadata = response.json()

    if metadata.get("issuer") != issuer:
        raise ValueError("OIDC discovery issuer did not match the configured issuer.")

    jwks_uri = metadata.get("jwks_uri")
    if not isinstance(jwks_uri, str):
        raise ValueError("OIDC discovery did not provide a valid JWKS URL.")
    parsed_jwks_uri = urlsplit(jwks_uri or "")
    if (
        parsed_jwks_uri.scheme != "https"
        or not parsed_jwks_uri.hostname
        or jwks_uri != GOOGLE_JWKS_URI
    ):
        raise ValueError("OIDC discovery did not provide a secure JWKS URL.")

    return PyJWKClient(jwks_uri, cache_jwk_set=True, lifespan=300)


def get_authorized_reviewer(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> ReviewerIdentity:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Reviewer authentication is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    issuer = os.getenv("TRUSTGUARD_OIDC_ISSUER", "").strip()
    audience = os.getenv("TRUSTGUARD_OIDC_AUDIENCE", "").strip()
    allowed_subjects = {
        subject.strip()
        for subject in os.getenv("TRUSTGUARD_REVIEWER_SUBJECTS", "").split(",")
        if subject.strip()
    }

    parsed_issuer = urlsplit(issuer)
    if (
        parsed_issuer.scheme != "https"
        or not parsed_issuer.hostname
        or issuer != GOOGLE_OIDC_ISSUER
        or parsed_issuer.username
        or parsed_issuer.password
        or parsed_issuer.query
        or parsed_issuer.fragment
        or not audience
        or not allowed_subjects
    ):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Reviewer authentication is not configured.",
        )

    token = credentials.credentials
    if len(token) > 16384:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid reviewer access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        signing_key = _jwks_client(issuer).get_signing_key_from_jwt(token)
    except jwt.DecodeError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid reviewer access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from error
    except PyJWKClientConnectionError as error:
        logger.error("Unable to retrieve reviewer signing keys: %s", error)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Reviewer identity provider is unavailable.",
        ) from error
    except PyJWKClientError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid reviewer access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from error
    except (httpx.HTTPError, ValueError) as error:
        logger.error("Unable to retrieve reviewer signing keys: %s", error)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Reviewer identity provider is unavailable.",
        ) from error

    try:
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=list(ALLOWED_ALGORITHMS),
            audience=audience,
            issuer=issuer,
            leeway=30,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid reviewer access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from error

    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Reviewer identity is missing from the access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if subject not in allowed_subjects:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This identity is not authorized to manage the catalogue.",
        )

    return ReviewerIdentity(subject=subject)
