import hashlib
import mimetypes
import os
import re
from pathlib import PurePath


MAX_UPLOAD_SIZE = 10 * 1024 * 1024
ALLOWED_EXTENSIONS = {
    ".txt", ".pdf", ".png", ".jpg", ".jpeg", ".gif",
    ".csv", ".json", ".xml", ".doc", ".docx", ".xls", ".xlsx",
    ".zip", ".exe", ".dll", ".bat", ".cmd", ".ps1", ".js",
    ".vbs", ".scr", ".msi", ".jar", ".apk",
}
RISKY_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".js", ".vbs",
    ".scr", ".msi", ".jar", ".apk",
}
TEXT_EXTENSIONS = {".txt", ".csv", ".json", ".xml", ".js", ".bat", ".cmd", ".ps1", ".vbs"}
SIGNATURES = (
    (b"%PDF-", ".pdf", "application/pdf"),
    (b"\x89PNG\r\n\x1a\n", ".png", "image/png"),
    (b"\xff\xd8\xff", ".jpg", "image/jpeg"),
    (b"GIF87a", ".gif", "image/gif"),
    (b"GIF89a", ".gif", "image/gif"),
    (b"MZ", ".exe", "application/x-msdownload"),
    (b"PK\x03\x04", ".zip", "application/zip"),
)


def validate_filename(filename: str) -> str:
    if not filename:
        raise ValueError("A filename is required.")
    clean_name = os.path.basename(filename).strip()
    clean_name = clean_name.replace("\x00", "")
    if not clean_name:
        raise ValueError("The filename is invalid.")
    if len(clean_name) > 255:
        raise ValueError("The filename is too long.")
    if clean_name.startswith((".", "-")):
        raise ValueError("The filename is invalid or hidden.")
    if re.search(r"[<>:\"/\\|?*\x00-\x1f]", clean_name):
        raise ValueError("The filename contains invalid characters.")

    suffixes = [suffix.lower() for suffix in PurePath(clean_name).suffixes]
    if not suffixes:
        raise ValueError("The file must have a valid extension.")
    if len(suffixes) > 2:
        raise ValueError("Suspicious filenames with excessive extensions are not allowed.")

    extension = suffixes[-1]
    if extension not in ALLOWED_EXTENSIONS:
        raise ValueError(f"The file type '{extension}' is not allowed.")

    if len(suffixes) >= 2:
        if suffixes[-2] != extension:
            raise ValueError("Suspicious double extensions are not allowed.")

    return clean_name


def inspect_file(filename: str, content_type: str, content: bytes) -> tuple[str, str, int, list[str]]:
    clean_name = os.path.basename(filename)
    extension = PurePath(clean_name).suffix.lower()
    size = len(content)
    reasons: list[str] = []
    score = 0

    if size == 0:
        raise ValueError("The uploaded file is empty.")
    if size > MAX_UPLOAD_SIZE:
        raise ValueError("The file exceeds the 10 MB upload limit.")

    detected_extension = ".unknown"
    detected_mime = content_type or mimetypes.guess_type(clean_name)[0] or "application/octet-stream"

    for signature, signature_extension, signature_mime in SIGNATURES:
        if content.startswith(signature):
            detected_extension = signature_extension
            detected_mime = signature_mime
            break

    if extension in TEXT_EXTENSIONS and b"\x00" not in content:
        detected_extension = extension
        detected_mime = content_type or mimetypes.guess_type(clean_name)[0] or "text/plain"

    if extension != detected_extension and detected_extension != ".unknown":
        score += 35
        reasons.append(f"File signature suggests {detected_extension}, but the filename extension is {extension}.")

    suspicious_name = re.search(r"(invoice|receipt|password|document|resume|payment|update|urgent)", clean_name, re.I)
    if suspicious_name:
        score += 10
        reasons.append("The filename uses social-engineering-style words.")

    if len(PurePath(clean_name).stem) < 3:
        score += 5
        reasons.append("The filename is unusually short.")

    if extension in RISKY_EXTENSIONS:
        score += 25
        reasons.append(f"The {extension} file type may contain executable or interpreted instructions.")

    if not reasons:
        reasons.append("No obvious static warning patterns were detected.")

    if score <= 24:
        risk_level = "Low"
    elif score <= 49:
        risk_level = "Medium"
    else:
        risk_level = "High"

    file_type = detected_mime
    return file_type, risk_level, min(score, 100), reasons


def sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()
