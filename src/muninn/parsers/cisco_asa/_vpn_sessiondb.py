"""Read the paired columns shared by ASA and FTD VPN session reports."""

import re
from typing import Annotated, NotRequired, TypedDict

from muninn.parsers._fields import populated
from muninn.schema import SchemaDoc


class Algorithm(TypedDict):
    """Protocol count and algorithm, when present."""

    count: int
    algorithm: NotRequired[str]


Protocol = Annotated[str, SchemaDoc("VPN protocol or tunnel type.")]
SessionIndex = Annotated[str, SchemaDoc("VPN session index.")]


_COMMON = {
    "Index": "index",
    "Protocol": "protocols",
    "Encryption": "encryption",
    "Hashing": "hashing",
    "Bytes Tx": "bytes_tx",
    "Bytes Rx": "bytes_rx",
    "Login Time": "login_time",
    "Duration": "duration",
}
# Some captures collapse the whitespace between columns to a single space.
_SECOND = re.compile(
    r"\s+(?=(?:Index|Public IP|Tunnel Group|VLAN|Tunnel Zone|Hashing|Bytes Rx|IP Addr|"
    r"Encryption|UDP Dst Port|Auth Mode|Rekey Left\([TD]\)|PFS Group|"
    r"Idle TO Left|Pkts Rx|D/H Group|Reval Left\(T\)|EoU Age\(T\)|Posture Token)\s*:)"
)


def columns(rows: list[str]) -> list[str]:
    """Split paired fields without treating an IPv6 address or time as a label."""
    cells = []
    for row in rows:
        # Search after the first label, so "Rem Auth Mode" stays intact.
        match = _SECOND.search(row, row.find(":") + 1)
        if match:
            cells.extend((row[: match.start()], row[match.end() :]))
        else:
            cells.append(row)
    return cells


def _algorithms(value: str, line: str) -> dict[str, Algorithm]:
    """Read compact or spaced protocol counts and algorithm names."""
    result: dict[str, Algorithm] = {}
    for part in re.split(r"\s+(?=\S+:)", value):
        match = re.fullmatch(r"(\S+):\s+\((\d+)\)(\S+)", part)
        if not match or match[1] in result:
            raise ValueError(f"Invalid protocol details: {line}")
        entry = Algorithm(count=int(match[2]))
        if populated(match[3]):
            entry["algorithm"] = match[3]
        result[match[1]] = entry
    return result


def _value(key: str, value: str, line: str) -> object:
    if key in {"bytes_tx", "bytes_rx", "tunnel_zone"}:
        if not value.isdecimal():
            raise ValueError(f"Invalid session counter: {line}")
        return int(value)
    if key in {"hashing", "encryption"} and ":" in value:
        return _algorithms(value, line)
    if key == "protocols":
        return value.split()
    return value


def session_fields(rows: list[str], labels: dict[str, str]) -> tuple[str, dict]:
    """Read the printed index and keep both plain and per-protocol algorithms."""
    names = _COMMON | labels
    fields: dict[str, object] = {}
    seen = set()
    for cell in columns(rows):
        label, sep, value = cell.partition(":")
        key = names.get(label.strip())
        if not sep or not key or key in seen:
            raise ValueError(f"Unexpected session field: {cell}")
        seen.add(key)
        value = value.strip()
        if populated(value):
            fields[key] = _value(key, value, cell)
    index = fields.pop("index", None)
    if not isinstance(index, str) or not index.isdecimal():
        raise ValueError(f"Missing or invalid session index: {rows}")
    return index, fields
