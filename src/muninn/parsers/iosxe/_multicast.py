"""Shared IOS-XE multicast value handling."""


def missing(value: str) -> bool:
    """Identify CLI placeholders without treating zero or stopped timers as unset."""
    return value.casefold() in {"", "-", "---", "?", "na", "n/a", "none", "not set"}
