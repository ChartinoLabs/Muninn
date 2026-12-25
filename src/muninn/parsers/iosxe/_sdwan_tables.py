"""Table headings, sparse cells and counters in IOS-XE SD-WAN reports."""

import re
from collections import deque
from typing import Annotated, NotRequired, TypedDict

from muninn.patterns import SEPARATOR_DASH_RE
from muninn.schema import SchemaDoc

from ._fhs import present
from ._fields import cli_lines
from ._security import table_fields


def table(output: str, heading: str) -> tuple[str, deque[str]]:
    """Keep indentation so continuation rows and missing columns stay distinct."""
    lines = cli_lines(output, aligned=True)
    for index, line in enumerate(lines):
        if SEPARATOR_DASH_RE.fullmatch(line.strip()) and index:
            header = lines[index - 1]
            if re.fullmatch(heading, " ".join(header.split())) and index + 1 < len(
                lines
            ):
                return header, deque(lines[index + 1 :])
            break
    raise ValueError(f"Missing SD-WAN table or rows for {heading}")


def table_rows(output: str, heading: str) -> deque[str]:
    """Return stripped data rows for tables with unambiguous row formats."""
    return deque(line.strip() for line in table(output, heading)[1])


def missing(value: str | None) -> bool:
    """Identify missing values, including empty quoted fields."""
    return not present(value) or value == '""'


def number(value: str, line: str) -> int:
    """Validate a reported count and retain the row on failure."""
    if not value.isdecimal():
        raise ValueError(f"Invalid number in row: {line}")
    return int(value)


def cells(line: str, header: str) -> list[str]:
    """Treat multiword column labels as one position in the heading."""
    return table_fields(line, re.sub(r"(?<=\S) (?=\S)", "_", header))


def unquote(value: str) -> str:
    """Remove surrounding CLI quotes, keeping the text inside verbatim."""
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


PolicyName = Annotated[str, SchemaDoc("Policy name.")]
VpnList = Annotated[str, SchemaDoc("VPN list name.")]
CounterName = Annotated[str, SchemaDoc("Policy counter name.")]


class PolicyCounter(TypedDict):
    """Packet and byte counts for a named policy counter."""

    packets: NotRequired[int]
    bytes: NotRequired[int]


def policy_counter(packets: str, octets: str, line: str) -> PolicyCounter:
    """Keep reported counts including zero, omitting unavailable columns."""
    result = PolicyCounter()
    if not packets and not octets:
        raise ValueError(f"Missing policy counts: {line}")
    if not missing(packets):
        result["packets"] = number(packets, line)
    if not missing(octets):
        result["bytes"] = number(octets, line)
    return result
