"""Read IOS-XE platform access list tables with a shared name and index layout."""

import re
from collections.abc import Iterator

from muninn.parsers.iosxe._evpn import wrapped_rows
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._security import report_rows


def access_list_rows(
    output: str, command: str, columns: str, pattern: re.Pattern[str]
) -> Iterator[re.Match[str]]:
    """Use header positions for blanks, touching columns, and wrapped ACL names."""
    rows = report_rows(output, rf"show platform software access-list {command}")
    heading = rows.popleft().strip()
    header = re.fullmatch(rf"(Access-list)\s+(Index)\s+{columns}", heading)
    divider = rows.popleft().strip() if rows else ""
    if not header or not re.fullmatch(r"-+", divider):
        raise ValueError(f"Invalid access list heading: {heading} {divider}")
    starts = [header.start(i) for i in range(1, 5)]
    for line, offsets in wrapped_rows(((r.rstrip(), starts) for r in rows), 1):
        yield match_columns(pattern, line, offsets)
