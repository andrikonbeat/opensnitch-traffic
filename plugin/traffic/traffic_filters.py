"""Date range helpers for the traffic dialog."""

from __future__ import annotations

import calendar
from datetime import date, datetime, timedelta
from typing import Optional

MODES = ("live", "today", "yesterday", "month", "custom")

MODE_LABELS = {
    "live": "Tiempo real",
    "today": "Hoy",
    "yesterday": "Ayer",
    "month": "Mes",
    "custom": "Personalizado",
}


def to_day(value) -> date:
    """Convert a date, datetime, or YYYY-MM-DD string to ``date``."""
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        return datetime.strptime(value.strip(), "%Y-%m-%d").date()
    raise ValueError("invalid date value: {0!r}".format(value))


def month_bounds(day) -> tuple:
    """Return (first_day, last_day) ISO strings for the month of ``day``."""
    day = to_day(day)
    last_date = calendar.monthrange(day.year, day.month)[1]
    first = date(day.year, day.month, 1)
    last = date(day.year, day.month, last_date)
    return first.isoformat(), last.isoformat()


def resolve_range(
    mode: str,
    today=None,
    custom_start: Optional[date] = None,
    custom_end: Optional[date] = None,
) -> tuple:
    """Resolve a filter mode into inclusive (start_day, end_day) ISO strings.

    Custom ranges with inverted dates are normalized (start <= end).
    """
    today = to_day(today) if today is not None else date.today()
    if mode in ("live", "today"):
        start = end = today
    elif mode == "yesterday":
        start = end = today - timedelta(days=1)
    elif mode == "month":
        first, last = month_bounds(today)
        return first, last
    elif mode == "custom":
        start = to_day(custom_start) if custom_start is not None else today
        end = to_day(custom_end) if custom_end is not None else today
        if start > end:
            start, end = end, start
    else:
        raise ValueError("unknown filter mode: {0!r}".format(mode))
    return start.isoformat(), end.isoformat()
