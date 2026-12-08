"""GuardianAI KMS - local key management.

Resolution order for a service key (all storage stays on this machine):

  1. Environment variable GUARDIANAI_KEY_<SERVICE> (base64 or hex, 32 bytes)
     or the shared GUARDIANAI_KEY (legacy SHIELDAI_KEY* names still work).
  2. Windows DPAPI-protected key file under .shield_keys/ (per-user,
     no master password needed; the blob is useless on another machine
     or another user account).
  3. On non-Windows: a key file with owner-only permissions (0600).

If no key exists, a fresh 32-byte key is generated and persisted.
"""
import base64
import binascii
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from guardian_ai.paths import data_dir, env

_KEY_BYTES = 32


class KeyConfigurationError(ValueError):
    """A key environment variable is present but is not valid key material."""


def _key_dir() -> Path:
    return data_dir() / ".shield_keys"


def _safe_name(service_name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in service_name)


def _key_path(service_name: str) -> Path:
    return _key_dir() / f"{_safe_name(service_name)}.key"


def key_reinitialization(service_name: str) -> Optional[dict]:
    path = _key_path(service_name)
    backup = path.with_name(path.name + ".backup")
    marker = path.with_name(path.name + ".reinitialized")
    if not backup.exists() and not marker.exists():
        return None
    recorded_at = None
    try:
        payload = json.loads(marker.read_text(encoding="utf-8"))
        if isinstance(payload, dict) and isinstance(
                payload.get("reinitialized_at"), str):
            recorded_at = payload["reinitialized_at"]
    except (OSError, ValueError):
        pass
    return {
        "reinitialized_at": recorded_at,
        "backup_file": backup.name if backup.exists() else None,
        "backup_path": str(backup) if backup.exists() else None,
        "marker_file": marker.name if marker.exists() else None,
        "marker_path": str(marker) if marker.exists() else None,
    }


def _decode_env_key(raw: str) -> Optional[bytes]:
    """Decode documented env-key forms. Hex must be tried even when the
    text is also syntactically valid base64: a 64-character hex key is
    valid base64 input but decodes to 48 bytes, so stopping at the first
    decoder would silently ignore every hex key."""
    for decode in (
            lambda: base64.b64decode(raw, validate=True),
            lambda: bytes.fromhex(raw)):
        try:
            key = decode()
        except (binascii.Error, ValueError):
            continue
        if len(key) == _KEY_BYTES:
            return key
    return None


def _env_key(service_name: str, include_shared: bool = True) -> Optional[bytes]:
    variables = [f"KEY_{service_name.upper()}"]
    if include_shared:
        variables.append("KEY")
    for var in variables:
        raw = env(var)
        if not raw:
            continue
        key = _decode_env_key(raw)
        if key is not None:
            return key
        # A configured but unreadable/short key is not an absent key.
        # Falling through to the shared key or key file would silently
        # authenticate with different key material than the operator set.
        raise KeyConfigurationError(
            f"environment key for {service_name} is not valid base64/hex "
            "32-byte key material")
    return None


def _dpapi(data: bytes, protect: bool) -> bytes:
    """Windows DPAPI via crypt32. Raises OSError when unavailable."""
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    func = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    func.argtypes = [ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR,
                     ctypes.POINTER(DATA_BLOB), wintypes.LPVOID,
                     wintypes.LPVOID, wintypes.DWORD,
                     ctypes.POINTER(DATA_BLOB)]
    func.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    in_buf = ctypes.create_string_buffer(data, len(data))
    blob_in = DATA_BLOB(len(data), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    if not func(ctypes.byref(blob_in), None, None, None, None, 0,
                ctypes.byref(blob_out)):
        raise OSError(f"DPAPI {'protect' if protect else 'unprotect'} failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _read_key_file(path: Path) -> Optional[bytes]:
    try:
        blob = path.read_bytes()
    except OSError:
        return None
    if os.name == "nt":
        try:
            raw = _dpapi(blob, protect=False)
        except OSError:
            return None
    else:
        raw = blob
    return raw if len(raw) == _KEY_BYTES else None


def _write_key_file(path: Path, key: bytes) -> None:
    key_dir = _key_dir()
    key_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(key_dir, 0o700)
        except OSError:
            pass
    blob = _dpapi(key, protect=True) if os.name == "nt" else key
    path.write_bytes(blob)
    if os.name != "nt":
        os.chmod(path, 0o600)


def get_key(service_name: str, include_shared: bool = True) -> bytes:
    """Return the persistent 32-byte key for a service, creating it if needed."""
    key = _env_key(service_name, include_shared=include_shared)
    if key:
        return key

    path = _key_path(service_name)
    had_key_file = path.exists()
    key = _read_key_file(path)
    if key is None:
        # Losing the old key permanently destroys access to encrypted
        # audit exports and HMAC validation of chain_state. Preserve the
        # unreadable bytes once before replacing them; best effort only.
        try:
            if path.exists():
                import shutil
                backup = path.with_name(path.name + ".backup")
                shutil.copyfile(path, backup)
                if os.name != "nt":
                    os.chmod(backup, 0o600)
        except Exception:
            pass
        if had_key_file:
            try:
                marker = path.with_name(path.name + ".reinitialized")
                payload = {
                    "service": service_name,
                    "reinitialized_at": datetime.now(timezone.utc)
                    .isoformat().replace("+00:00", "Z"),
                    "reason": "key file unreadable or invalid",
                }
                backup = path.with_name(path.name + ".backup")
                if backup.exists():
                    payload["backup_file"] = backup.name
                marker.write_text(json.dumps(payload, sort_keys=True) + "\n",
                                  encoding="utf-8")
                if os.name != "nt":
                    os.chmod(marker, 0o600)
            except OSError:
                pass
        key = secrets.token_bytes(_KEY_BYTES)
        try:
            _write_key_file(path, key)
        except OSError:
            pass  # ephemeral key; still functional within this process
    return key


__all__ = ["get_key", "key_reinitialization", "KeyConfigurationError"]
