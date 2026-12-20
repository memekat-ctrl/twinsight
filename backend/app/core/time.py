"""One clock for the whole app. Times are stored as UTC without a timezone label,
because SQLite does not keep timezones; using one helper keeps comparisons consistent."""
from datetime import UTC, datetime


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)
