"""Common field format of IOS XR NetFlow map displays."""

from collections.abc import Iterator


def fields(block: str) -> Iterator[tuple[str, str]]:
    """Skip unset fields and leave wrapped exporter lists to the monitor parser."""
    for line in block.splitlines():
        key, _, raw = line.partition(":")
        value = raw.strip()
        if value not in {"", "N/A"}:
            yield key.strip(), value
