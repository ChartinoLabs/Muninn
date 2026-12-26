"""Read the headers shared by LISP subscription summaries and details."""

import re
from collections.abc import Iterator

from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import blocks, counter_value, is_placeholder
from muninn.parsers.iosxe._lisp_instance import lines, table_rows

_SERVER = rf"LISP MS EID Subscriptions for LISP (\d+) IID (\d+), ({NUMBER}) entries"
_CLIENT = (
    r"LISP EID Subscriptions for LISP (\d+) EID-table (.+) "
    rf"\(IID (\d+)\), ({NUMBER}) entries"
)


def subscriptions(
    output: str,
    *,
    server: bool,
    columns: str = "",
    pattern: re.Pattern[str] | None = None,
) -> Iterator[tuple[str, str, dict[str, object], list[str]]]:
    """Read each printed scope and count, including explicit zero-entry replies."""
    seen: set[tuple[str, str]] = set()
    for match, data in blocks(lines(output), _SERVER if server else _CLIENT):
        router, *tables, iid, total = match.groups()
        if (router, iid) in seen:
            raise ValueError(f"Duplicate subscription table: {match[0]}")
        seen.add((router, iid))
        fields: dict[str, object] = {"prefixes": {}}
        if tables and not is_placeholder(tables[0]):
            fields["eid_table"] = tables[0]
        count = counter_value(total, match[0])
        if count is not None:
            fields["entries"] = count
        if pattern and data:
            if " ".join(data[0].split()) != columns:
                raise ValueError(f"Unexpected subscription columns: {data[0]}")
            data = list(table_rows(data, pattern))
        if count != 0 and not data:
            raise ValueError(f"Missing subscriptions: {match[0]}")
        yield router, iid, fields, data


def sources(value: str) -> list[str]:
    """Preserve each subscription source in printed order."""
    return [
        part.strip() for part in value.split(",") if not is_placeholder(part.strip())
    ]
