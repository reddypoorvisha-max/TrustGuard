import ipaddress
import socket
from urllib.parse import urlsplit

from fastapi import HTTPException


INTERNAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home")
LIMITATIONS = (
    "Heuristic-only analysis; no website content was fetched or executed."
    " This manual BrowseSafe scan uses heuristic URL analysis only; it does not query OpenPhish or other threat-intelligence feeds."
    " Automatic background protection checks configured providers separately. This scan does not guarantee safety."
)


def validate_public_url(submitted_url: str) -> tuple[str, str]:
    url = submitted_url.strip()
    if not url or any(character.isspace() for character in url):
        raise HTTPException(status_code=400, detail="Enter a valid website URL.")

    try:
        parsed = urlsplit(url)
    except ValueError:
        raise HTTPException(status_code=400, detail="The URL is malformed.")

    if parsed.scheme.lower() not in ("http", "https"):
        raise HTTPException(status_code=400, detail="Only HTTP and HTTPS URLs are allowed.")
    if not parsed.hostname:
        raise HTTPException(status_code=400, detail="The URL does not contain a valid hostname.")
    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail="URLs containing credentials are not allowed.")

    hostname = parsed.hostname.lower().rstrip(".")
    if hostname == "localhost" or hostname.endswith(INTERNAL_SUFFIXES):
        raise HTTPException(status_code=400, detail="Localhost and internal hostnames are not allowed.")

    try:
        if parsed.port is not None:
            if not 1 <= parsed.port <= 65535:
                raise HTTPException(status_code=400, detail="The URL contains an invalid port.")
    except ValueError:
        raise HTTPException(status_code=400, detail="The URL contains an invalid port.")

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None

    if address is not None:
        if not address.is_global:
            raise HTTPException(status_code=400, detail="IP-address URLs and non-public network addresses are not allowed.")

    try:
        resolved_addresses = {
            item[4][0]
            for item in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        }
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="The hostname could not be resolved.")

    if not resolved_addresses:
        raise HTTPException(status_code=400, detail="The hostname did not resolve to an address.")

    for resolved_address in resolved_addresses:
        try:
            ip_address = ipaddress.ip_address(resolved_address)
        except ValueError:
            raise HTTPException(status_code=400, detail="The hostname resolved to an invalid address.")
        if not ip_address.is_global:
            raise HTTPException(status_code=400, detail="Private, loopback, link-local or internal destinations are not allowed.")

    return url, hostname


def analyze_url(url: str, hostname: str) -> tuple[str, int, list[str]]:
    score = 0
    reasons: list[str] = []

    parsed = urlsplit(url)
    labels = [label for label in hostname.split(".") if label]

    if parsed.scheme.lower() == "http":
        score += 15
        reasons.append("The URL uses HTTP instead of HTTPS.")

    try:
        ipaddress.ip_address(hostname)
        score += 30
        reasons.append("The URL uses an IP address instead of a domain name.")
    except ValueError:
        pass

    if len(labels) > 4:
        score += 20
        reasons.append("The domain contains an excessive number of subdomains.")

    suspicious_tokens = ("login", "verify", "secure", "account", "update", "bank", "signin")
    token_matches = [token for token in suspicious_tokens if token in hostname]
    if token_matches:
        score += 10
        reasons.append("The domain contains security-related words that can be used in misleading URLs.")

    if "@" in url:
        score += 25
        reasons.append("The URL contains an at-sign that may obscure its destination.")

    if "%" in url or "\\" in url:
        score += 15
        reasons.append("The URL contains encoded or unusual path characters.")

    if len(hostname) > 63:
        score += 10
        reasons.append("The hostname is unusually long.")

    if not reasons:
        reasons.append("No obvious heuristic warning patterns were detected.")

    if score <= 29:
        risk_level = "Low"
    elif score <= 59:
        risk_level = "Medium"
    else:
        risk_level = "High"

    return risk_level, min(score, 100), reasons
