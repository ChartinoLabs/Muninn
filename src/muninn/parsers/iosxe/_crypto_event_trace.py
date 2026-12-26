"""Timestamped records shared by IOS-XE crypto event traces."""

import re
from typing import Required, TypedDict, cast

from muninn.parsers.iosxe._security import PLACEHOLDER, Lines, has_value


class CryptoEvent(TypedDict, total=False):
    """One trace record, including any continuation lines."""

    timestamp: Required[str]
    trace: str
    trustpoint: str
    sa_id: int
    session_id: int
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    role: str
    event_type: str
    operation: str
    message: Required[str]
    sa_dest: str
    sa_proto: str
    sa_spi: str
    sa_spi_decimal: int
    sa_trans: str
    sa_conn_id: int
    sa_lifetime_k: int
    sa_lifetime_seconds: int | str
    local_proxy: str
    remote_proxy: str
    protocol: str
    traceback: str


class CryptoTrace(TypedDict, total=False):
    """Tracing status and events in the order printed by the CLI."""

    tracing: str
    source: str
    events: list[CryptoEvent]


_TIMESTAMP = r"(\*?[A-Za-z]{3}\s+\d{1,2} \d\d:\d\d:\d\d\.\d+):\s+(.+)"
# A slash in N/A belongs to the placeholder, not the port or lifetime pair.
_NUMBER = rf"(?:\d+|{PLACEHOLDER})"
_IKE = re.compile(
    rf"SA ID:\s*(?P<sa_id>{_NUMBER})\s+SESSION ID:\s*(?P<session_id>{_NUMBER})\s+"
    rf"(?:Remote:\s*(?P<remote_address>{PLACEHOLDER}|[^/\s]+)/"
    rf"(?P<remote_port>{_NUMBER})\s+)?"
    rf"(?:Local:\s*(?P<local_address>{PLACEHOLDER}|[^/\s]+)/"
    rf"(?P<local_port>{_NUMBER})\s+)?"
    r"(?:\((?P<role>\S+)\)\s+)?(?P<message>(?!Remote:|Local:)\S.*)"
)
_IPSEC = re.compile(
    r"(?P<event_type>IPSEC-[^:]+):(?P<operation>[^:]+):\s+"
    r"(?:SESSION ID:\s*(?P<session_id>[^,]+),\s*)?(?P<body>.+)"
)
_SA = re.compile(
    r"(?P<message>sa \S+\s*:\s*\(sa\))\s+sa_dest\s*=\s*(?P<sa_dest>[^,]+),\s*"
    r"sa_proto\s*=\s*(?P<sa_proto>[^,]+),\s*"
    r"sa_spi\s*=\s*(?P<sa_spi>\S+)\((?P<sa_spi_decimal>[^)]+)\),\s*"
    r"sa_trans\s*=\s*(?P<sa_trans>[^,]+?),\s*sa_conn_id\s*=\s*(?P<sa_conn_id>[^,]+),\s*"
    rf"sa_lifetime\(k/sec\)\s*=\s*\((?P<sa_lifetime_k>{_NUMBER})/"
    rf"(?P<sa_lifetime_seconds>{_NUMBER}|(?i:never))\)"
)
_ENDPOINTS = re.compile(
    r"(?P<message>sa \S+\s*:\s*\(sa\)|KMI [^,]+)"
    r"(?:,\s*loc:\s*(?P<local_address>[^,]+),\s*rem:\s*(?P<remote_address>[^,]+)"
    r"(?:,\s*l_proxy:\s*(?P<local_proxy>[^,]+),\s*r_proxy:\s*(?P<remote_proxy>[^,]+))?"
    rf"(?:,\s*port loc/rem:\s*(?P<local_port>{_NUMBER})/(?P<remote_port>{_NUMBER}))?"
    r"(?:,\s*prot:\s*(?P<protocol>[^,]+))?)?"
)
_PKI_CONTINUATION = (
    r"(?:User-Agent|Host|CSR Fingerprint (?:\(unsigned\) )?\S+|Issuer-name|"
    r"Subject-name|Serial-number|End-date|Auto-Renewal)\s*:\s*.+"
)
_NUMBERS = {
    "sa_id",
    "session_id",
    "local_port",
    "remote_port",
    "sa_spi_decimal",
    "sa_conn_id",
    "sa_lifetime_k",
}


def _ipsec(body: str, row: str) -> dict[str, str]:
    header = _IPSEC.fullmatch(body)
    if not header:
        raise ValueError(f"Invalid IPsec event: {row}")
    data = header.groupdict("")
    payload = data.pop("body")
    details = _SA.fullmatch(payload) or _ENDPOINTS.fullmatch(payload)
    if not details:
        raise ValueError(f"Invalid IPsec event details: {row}")
    return data | details.groupdict("")


def _payload(body: str, row: str, lines: Lines) -> dict[str, str]:
    if body.startswith("IPSEC-"):
        return _ipsec(body, row)
    if body.startswith("SA ID:"):
        if not (ike := _IKE.fullmatch(body)):
            raise ValueError(f"Invalid IKE event: {row}")
        return ike.groupdict("")
    if body.startswith("Trustpoint-"):
        if not (pki := re.fullmatch(r"Trustpoint-\s+([^:]+):\s*(.*)", body)):
            raise ValueError(f"Invalid PKI event: {row}")
        parts = [pki[2]] if pki[2] else []
        while more := lines.take(_PKI_CONTINUATION):
            parts.append(more[0])
        if not parts:
            raise ValueError(f"Missing PKI message after {row} {lines.next_line}")
        return {"trustpoint": pki[1], "message": "\n".join(parts)}
    return {"message": body}


def _event(row: re.Match[str], lines: Lines) -> CryptoEvent:
    data: dict[str, str | int] = {"timestamp": row[1]}
    body = row[2]
    if merged := re.fullmatch(r"([a-z0-9]+_\w+):\s+(.+)", body):
        data["trace"], body = merged.groups()
    for name, value in _payload(body, row[0], lines).items():
        value = value.strip()
        if name != "message" and not has_value(value):
            continue
        if name in _NUMBERS and not value.isdecimal():
            raise ValueError(f"Invalid {name}: {row[0]}")
        if name in _NUMBERS or (name == "sa_lifetime_seconds" and value.isdecimal()):
            data[name] = int(value)
        else:
            data[name] = value
    if traceback := lines.value(r"-Traceback=\s*(.+)"):
        data["traceback"] = traceback
    return cast(CryptoEvent, data)


def read_trace(lines: Lines) -> CryptoTrace:
    """Read one buffer without consuming the next heading or the final counter."""
    trace = CryptoTrace()
    if status := lines.take(r"Tracing currently (.+?), from (.+)"):
        if has_value(status[1]):
            trace["tracing"] = status[1]
        if has_value(status[2]):
            trace["source"] = status[2]
    while row := lines.take(_TIMESTAMP):
        trace.setdefault("events", []).append(_event(row, lines))
    return trace
