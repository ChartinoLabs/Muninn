"""Shared IOS-XE table conventions."""


def is_placeholder(value: str) -> bool:
    """Recognize missing values without treating numeric zero as missing."""
    return value.casefold() in {"", "-", "--", "---", "na", "n/a", "none"}
