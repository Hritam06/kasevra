"""V3 cryptographic key lifecycle management using HMAC-SHA256.

Key material is stored as a protected local file with restrictive permissions.
This module does not encrypt key material at rest; protect the key directory
and its backups accordingly.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

FORMAT = "kasevra-cryptographic-key-v3"
SCHEMA_VERSION = "3.0.0"
ALGORITHM = "HMAC-SHA256"
KEY_BYTES = 32
MAX_KEY_FILE_BYTES = 16 * 1024
SIGNATURE_FORMAT = "kasevra-hmac-signature-v1"


class KeyManagementV3Error(Exception):
    """Raised when cryptographic key management fails safely."""


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise KeyManagementV3Error(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _key_directory(path: str | os.PathLike[str]) -> Path:
    directory = Path(os.path.abspath(path))
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = directory.lstat()
    except OSError as exc:
        raise KeyManagementV3Error("Cannot prepare key directory") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise KeyManagementV3Error("Key directory must be a non-symlink directory")
    if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
        raise KeyManagementV3Error(
            "Key directory permissions must exclude group and others"
        )
    return directory


def _write_exclusive(path: Path, content: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        raise
    except OSError as exc:
        raise KeyManagementV3Error("Cannot safely create key file") from exc
    try:
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("Short write while saving key")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

    if os.name == "posix":
        os.chmod(path, 0o600)
        if stat.S_IMODE(path.stat().st_mode) != 0o600:
            raise KeyManagementV3Error("Key file permissions are not restrictive")


def generate_hmac_key(
    key_directory: str | os.PathLike[str],
) -> Path:
    """Generate and persist a new independent 256-bit HMAC key."""
    directory = _key_directory(key_directory)
    material = secrets.token_bytes(KEY_BYTES)
    key_id = hashlib.sha256(material).hexdigest()
    record = {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "key_id": key_id,
        "key_length_bytes": KEY_BYTES,
        "created_at": datetime.now(UTC).isoformat(),
        "key_material_base64": base64.b64encode(material).decode("ascii"),
    }
    path = directory / f"key-{key_id}.json"
    encoded = _canonical_bytes(record)
    if len(encoded) > MAX_KEY_FILE_BYTES:
        raise KeyManagementV3Error("Generated key record exceeds maximum size")
    _write_exclusive(path, encoded)
    return path


def rotate_hmac_key(
    key_directory: str | os.PathLike[str],
) -> Path:
    """Create a new key without modifying or deleting previously stored keys."""
    return generate_hmac_key(key_directory)


def load_hmac_key(
    key_path: str | os.PathLike[str],
) -> dict[str, Any]:
    """Load and validate a protected HMAC key file without following symlinks."""
    path = Path(key_path)
    try:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise KeyManagementV3Error("Key file must be a regular non-symlink file")
        if info.st_size > MAX_KEY_FILE_BYTES:
            raise KeyManagementV3Error("Key file exceeds maximum size")
        if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
            raise KeyManagementV3Error("Key file permissions expose key material")

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        descriptor = os.open(path, flags)
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
                info.st_dev,
                info.st_ino,
            ):
                raise KeyManagementV3Error("Key file changed while opening")
            chunks: list[bytes] = []
            remaining = MAX_KEY_FILE_BYTES + 1
            while remaining:
                chunk = os.read(descriptor, min(4096, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(descriptor)
        if len(raw) > MAX_KEY_FILE_BYTES:
            raise KeyManagementV3Error("Key file exceeds maximum size")
        record = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except KeyManagementV3Error:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise KeyManagementV3Error("Cannot safely load HMAC key") from exc

    if not isinstance(record, dict):
        raise KeyManagementV3Error("Invalid key record")
    if record.get("format") != FORMAT:
        raise KeyManagementV3Error("Unsupported key format")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise KeyManagementV3Error("Unsupported key schema")
    if record.get("algorithm") != ALGORITHM:
        raise KeyManagementV3Error("Unsupported key algorithm")
    if record.get("key_length_bytes") != KEY_BYTES:
        raise KeyManagementV3Error("Invalid key length declaration")

    encoded = record.get("key_material_base64")
    if not isinstance(encoded, str):
        raise KeyManagementV3Error("Missing key material")
    try:
        material = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise KeyManagementV3Error("Invalid key material encoding") from exc
    if len(material) != KEY_BYTES:
        raise KeyManagementV3Error("Invalid key material length")

    key_id = hashlib.sha256(material).hexdigest()
    if record.get("key_id") != key_id:
        raise KeyManagementV3Error("Key identifier does not match key material")
    if path.name != f"key-{key_id}.json":
        raise KeyManagementV3Error("Key filename does not match key identifier")

    return {
        "key_id": key_id,
        "algorithm": ALGORITHM,
        "key_material": material,
        "created_at": record.get("created_at"),
    }


def sign_bytes(
    data: bytes,
    key_path: str | os.PathLike[str],
) -> dict[str, str]:
    """Create a versioned HMAC signature record for bytes."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    key = load_hmac_key(key_path)
    signature = hmac.new(key["key_material"], data, hashlib.sha256).hexdigest()
    return {
        "format": SIGNATURE_FORMAT,
        "algorithm": ALGORITHM,
        "key_id": key["key_id"],
        "signature": signature,
    }


def verify_bytes(
    data: bytes,
    signature_record: dict[str, Any],
    key_path: str | os.PathLike[str],
) -> bool:
    """Verify a signature using its original key, including after key rotation."""
    if not isinstance(data, bytes) or not isinstance(signature_record, dict):
        return False
    key = load_hmac_key(key_path)
    if signature_record.get("format") != SIGNATURE_FORMAT:
        return False
    if signature_record.get("algorithm") != ALGORITHM:
        return False
    if signature_record.get("key_id") != key["key_id"]:
        return False
    signature = signature_record.get("signature")
    if (
        not isinstance(signature, str)
        or len(signature) != 64
        or any(char not in "0123456789abcdef" for char in signature)
    ):
        return False
    expected = hmac.new(key["key_material"], data, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)
