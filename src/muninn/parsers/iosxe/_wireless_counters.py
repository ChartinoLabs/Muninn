"""Parse labeled IOS-XE wireless counters and settings."""

from ._fields import counter_value, read_fields


def wireless_fields(
    lines: list[str], labels: dict[str, str], integers: set[str]
) -> dict[str, str | int]:
    """Check for repeated labels before read_fields omits empty values."""
    seen: set[str] = set()
    for line in lines:
        label = " ".join(line.partition(":")[0].split())
        if label in seen:
            raise ValueError(f"Duplicate wireless field: {line}")
        seen.add(label)
    return read_fields(lines, labels, integers, strict=True)


def wireless_counters(lines: list[str]) -> dict[str, int]:
    """Keep each printed label, including reasons containing commas."""
    counts: dict[str, int] = {}
    seen: set[str] = set()
    for line in lines:
        label, sep, raw = line.partition(":")
        label = label.strip()
        if not sep or not label or not raw.strip() or label in seen:
            raise ValueError(f"Invalid or duplicate wireless counter: {line}")
        seen.add(label)
        if (value := counter_value(raw.strip(), line)) is not None:
            counts[label] = value
    if not lines:
        raise ValueError("Missing wireless counters")
    return counts
