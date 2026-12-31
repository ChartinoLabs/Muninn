"""Read the common layout of AireOS RADIUS and TACACS server summaries."""

import re
from collections import Counter

from muninn.parsers.cisco_aireos._aireos import (
    Field,
    aligned,
    cells,
    indented,
    lines,
    match,
    put,
    sections,
    settings,
    table,
)


def _server_row(pattern: str, row: str, divider: str, port: int) -> re.Match[str]:
    # Redacted addresses shift the port and all following columns together.
    starts = [part.start() for part in re.finditer("-+", divider)]
    if len(starts) <= port + 1:
        raise ValueError(f"Invalid server divider: {divider}")
    offsets = Counter(
        word.start() - start
        for word in re.finditer(r"\S+", row)
        for start in starts[port:]
        if 0 <= word.start() - start < starts[port + 1] - starts[port]
    )
    if offsets:
        shift = offsets.most_common(1)[0][0]
        starts[port:] = [start + shift for start in starts[port:]]
        if parts := aligned(row, starts):
            text = "  ".join(part or "-" for part in parts)
            if entry := re.fullmatch(pattern, text):
                return entry
    return match(pattern, row)


def server_summary(
    output: str,
    *,
    labels: dict[str, Field],
    fallback: dict[str, Field],
    titles: dict[str, str],
    header: str,
    pattern: str,
    columns: tuple[Field, ...],
) -> dict:
    """Read the fallback test and keep server indices local to each function."""
    groups = sections(lines(output), set(titles) | {"Fallback Test:"})
    fields = groups.pop("")
    probes, rest = indented(groups.pop("Fallback Test:", []))
    result = settings(fields + rest, labels)
    if values := settings(probes, fallback):
        result["fallback_test"] = values
    for title, rows in groups.items():
        servers: dict = {}
        for row in table(rows, header):
            entry = _server_row(
                pattern,
                row,
                rows[1],
                header.replace("Server Address", "Server").split().index("Port"),
            )
            put(servers, entry[1], cells(row, columns, entry.groups()[1:]), row)
        result[titles[title]] = servers
    if not result:
        raise ValueError("Missing server summary")
    return result
