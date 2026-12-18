"""Split IOS-XR process reports at explicit node boundaries."""

import re

_LOCATION = re.compile(
    r"^[ \t]*(?:node|location):[ \t]*([^\s:]+):?[ \t]*\r?$",
    re.IGNORECASE | re.MULTILINE,
)


def process_locations(output: str) -> tuple[str | None, dict[str, str]]:
    """Group repeated sections of the same node without mixing local job IDs."""
    parts = _LOCATION.split(output)
    sections: dict[str, list[str]] = {}
    for name, body in zip(parts[1::2], parts[2::2], strict=True):
        sections.setdefault(name, []).append(body)
    locations = {name: "\n".join(bodies) for name, bodies in sections.items()}
    prefix = parts[0]
    if sections and not re.search(r"(?im)^\s*(?:jid\s|job id:)", prefix):
        return None, locations
    return prefix, locations
