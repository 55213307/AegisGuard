"""The checks behind the admin dashboard's Platform Service Status panel.

Every state is measured when the dashboard asks, never assumed. Only what the
admin backend can really check is listed: itself, the shared database and the
company portal that the login links point to.
"""

from __future__ import annotations

import logging
from urllib.error import HTTPError
from urllib.request import urlopen

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.schemas.dashboard import ServiceStatus

log = logging.getLogger("aegisguard.status")

PORTAL_TIMEOUT_SECONDS = 3


def api_server() -> ServiceStatus:
    # This code only runs while the API is answering the dashboard's request.
    return ServiceStatus(status="ok", label="Operational")


def database(db: Session) -> ServiceStatus:
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        log.exception("The database check failed")
        db.rollback()
        return ServiceStatus(status="down", label="Not responding")
    return ServiceStatus(status="ok", label="Operational")


def company_portal() -> ServiceStatus:
    """Asks for the company portal's sign-in page at the configured address."""
    url = settings.company_portal_url.rstrip("/") + "/login.html"
    if not url.startswith(("http://", "https://")):
        return ServiceStatus(status="unknown", label="Address not set")
    try:
        with urlopen(url, timeout=PORTAL_TIMEOUT_SECONDS):
            pass
    except HTTPError as exc:  # it answered, but not with the page
        return ServiceStatus(status="warn", label=f"Error {exc.code}")
    except (OSError, ValueError):
        return ServiceStatus(status="down", label="Unreachable")
    return ServiceStatus(status="ok", label="Operational")


def overall(services: dict[str, ServiceStatus]) -> str:
    """The Platform Status card: Operational only if every check passed."""
    return "Operational" if all(s.status == "ok" for s in services.values()) else "Degraded"
