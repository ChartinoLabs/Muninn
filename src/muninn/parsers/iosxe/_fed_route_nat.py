"""Read the pipe-delimited tables in FED NAT reports."""

from collections.abc import Iterator

from muninn.patterns import IPV4_ADDRESS_RE

from ._fed_insight_l2l3 import Row
from ._fields import is_placeholder
from ._security import Lines


def nat_rows(lines: Lines, header: str, fields: str) -> Iterator[Row]:
    """Validate column order and retain blanks, including the static rule type."""
    title = lines.expect(r".+\|")[0]
    if " ".join(title.split()) != header:
        raise ValueError(f"Unexpected NAT columns: {title}")
    lines.expect("-+")
    names = fields.split()
    while lines.rows:
        # A long name can push its closing delimiter onto the next line.
        if (
            len(lines.rows) > 1
            and lines.rows[1].startswith("|")
            and not lines.next_line.endswith("|")
            and lines.next_line.count("|") + lines.rows[1].count("|") == len(names)
        ):
            first = lines.rows.popleft()
            lines.rows[0] = first + lines.rows[0]
        if not (line := lines.take(r".+\|")):
            break
        cells = [value.strip() for value in line[0][:-1].split("|")]
        if len(cells) != len(names) or not any(cells):
            raise ValueError(f"Invalid NAT row: {line[0]}")
        data = dict(zip(names, cells, strict=True))
        for name in ("src_addr", "dst_addr", "local_ip", "global_ip"):
            address = data.get(name, "")
            if not is_placeholder(address) and not IPV4_ADDRESS_RE.fullmatch(address):
                raise ValueError(f"Invalid NAT address: {line[0]}")
        yield Row(line[0], data)


def total(lines: Lines, name: str, *, populated: bool) -> int | None:
    """Allow a header without rows only for an explicit zero count."""
    count = lines.number(rf"Number of {name}\s*:\s*(.+)")
    if not populated and count != 0:
        raise ValueError(f"Missing NAT {name} before: {lines.next_line}")
    return count
