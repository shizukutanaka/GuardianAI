"""Persistent user-preference loading.

A missing config.json means defaults. An existing but unreadable or
non-object config.json is corruption, not defaults: callers get the error
explicitly so security-sensitive preferences cannot disappear silently.
"""
import json
from pathlib import Path

from guardian_ai.paths import data_dir, env

NO_NETWORK_MESSAGE = "outbound calls disabled (no_network)"


def read_config(path=None) -> dict:
    """Read config.json as {exists, data, error}; never raises for bad content."""
    try:
        cfg_path = Path(path) if path is not None else data_dir() / "config.json"
        if not cfg_path.exists():
            return {"exists": False, "data": {}, "error": None}
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("config.json is not a JSON object")
        if ("lang" in data and data["lang"] not in ("ja", "en")):
            raise ValueError("config.json has an invalid lang value")
        if ("no_network" in data and data["no_network"]
                not in ("on", "off", "1", "0", True, False)):
            raise ValueError("config.json has an invalid no_network value")
    except Exception as e:
        return {"exists": True, "data": {}, "error": str(e)}
    return {"exists": True, "data": data, "error": None}


def outbound_block_reason():
    """None when user-invoked outbound calls are allowed, else the reason.

    A corrupted config fails closed: the no_network preference may have
    been present in the unreadable bytes, so treating the file as empty
    could re-enable the product's only outbound path without consent.
    """
    if env("NO_NETWORK"):
        return NO_NETWORK_MESSAGE
    cfg = read_config()
    if cfg["error"]:
        return ("config.json is unreadable - outbound calls disabled "
                f"({cfg['error']})")
    if cfg["data"].get("no_network") in ("on", "1", True):
        return NO_NETWORK_MESSAGE
    return None


__all__ = ["NO_NETWORK_MESSAGE", "read_config", "outbound_block_reason"]
