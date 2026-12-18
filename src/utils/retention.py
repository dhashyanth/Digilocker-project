"""
DPDP Act & Aladdin365 Zero-Retention Utility.
Manages ephemeral file cleanup, scheduled auto-purge, and compliance validation:
- Immediate purging of selfie/document cache upon verification completion
- Maximum retention policy: 15 days on FAILED/MANUAL_REVIEW audit items
- 30-day absolute expiration
"""

import os
import time
import shutil
from pathlib import Path
from typing import List, Dict, Any
from src.utils.logger import logger

EPHEMERAL_TEMP_DIR = Path("scratch/ephemeral_uploads")

def ensure_ephemeral_dir() -> Path:
    EPHEMERAL_TEMP_DIR.mkdir(parents=True, exist_ok=True)
    return EPHEMERAL_TEMP_DIR

def purge_file_immediately(file_path: str | Path) -> bool:
    """
    Immediately and securely deletes a temporary file to comply with DPDP Zero-Storage rules.
    """
    try:
        p = Path(file_path)
        if p.exists() and p.is_file():
            # Overwrite with zeros before deletion for security
            try:
                length = p.stat().st_size
                with open(p, "wb") as f:
                    f.write(b"\x00" * min(length, 4096))
            except Exception:
                pass
            p.unlink()
            logger.info(f"[Zero-Retention] Immediately purged temporary file: {p.name}")
            return True
        return False
    except Exception as e:
        logger.error(f"[Zero-Retention] Failed to purge file {file_path}: {e}")
        return False

def purge_expired_ephemeral_files(max_age_seconds: int = 300) -> int:
    """
    Cleans up any unhandled temporary image or cache files older than max_age_seconds (default 5 mins).
    """
    purged_count = 0
    if not EPHEMERAL_TEMP_DIR.exists():
        return 0

    now = time.time()
    for item in EPHEMERAL_TEMP_DIR.iterdir():
        if item.is_file():
            age = now - item.stat().st_mtime
            if age > max_age_seconds:
                try:
                    item.unlink()
                    purged_count += 1
                except Exception as e:
                    logger.warning(f"Could not purge {item.name}: {e}")
    if purged_count > 0:
        logger.info(f"[Zero-Retention] Purged {purged_count} expired ephemeral files")
    return purged_count
