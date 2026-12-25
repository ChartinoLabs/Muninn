"""Parse IOS-XE 'show ntp associations detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_ntp_associations import PeerAddress
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._timing import add, blocks, lines, present

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ntp_associations_detail import (
        ShowNtpAssociationsDetailResultWithNulls,
    )


class CpuLoad(TypedDict):
    """CPU load percentages in the session preamble."""

    five_seconds_percent: NotRequired[int]
    five_seconds_interrupt_percent: NotRequired[int]
    one_minute_percent: NotRequired[int]
    five_minutes_percent: NotRequired[int]


class Association(TypedDict):
    """Peer status, timestamps, packet counts, and ordered filter samples."""

    configuration: NotRequired[str]
    status: NotRequired[list[str]]
    stratum: NotRequired[int]
    ref_id: NotRequired[str]
    ref_time: NotRequired[str]
    our_mode: NotRequired[str]
    peer_mode: NotRequired[str]
    our_poll_interval: NotRequired[int]
    peer_poll_interval: NotRequired[int]
    root_delay_ms: NotRequired[float]
    root_dispersion: NotRequired[float]
    reach_raw: NotRequired[Annotated[str, SchemaDoc("Octal reachability register.")]]
    reach: NotRequired[Annotated[int, SchemaDoc("Reachability decoded from octal.")]]
    sync_distance: NotRequired[float]
    delay_ms: NotRequired[float]
    offset_ms: NotRequired[float]
    dispersion: NotRequired[float]
    jitter_ms: NotRequired[float]
    precision: NotRequired[str]
    version: NotRequired[int]
    assoc_id: NotRequired[int]
    assoc_name: NotRequired[str]
    assoc_in_packets: NotRequired[int]
    assoc_out_packets: NotRequired[int]
    assoc_error_packets: NotRequired[int]
    org_time: NotRequired[str]
    rec_time: NotRequired[str]
    xmt_time: NotRequired[str]
    filtdelay: NotRequired[list[float | None]]
    filtoffset: NotRequired[list[float | None]]
    filterror: NotRequired[list[float | None]]
    minpoll: NotRequired[int]
    maxpoll: NotRequired[int]


class ShowNtpAssociationsDetailResult(TypedDict):
    """NTP associations by address family and peer address."""

    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    associations: dict[AddressFamily, dict[PeerAddress, Association]]


_HEADER = r"(\S+)\s+([^,]+),\s*([^,]+),\s*(?:(.+),\s*)?stratum (\S+)"
_PATTERNS = (
    re.compile(r"ref ID (?P<ref_id>\S+)\s*, time (?P<ref_time>.+)"),
    re.compile(
        r"our mode (?P<our_mode>[^,]+), peer mode (?P<peer_mode>[^,]+), "
        r"our poll intvl (?P<our_poll_interval>\S+), "
        r"peer poll intvl (?P<peer_poll_interval>\S+)"
    ),
    re.compile(
        r"root delay (?P<root_delay_ms>\S+) msec, root disp (?P<root_dispersion>\S+), "
        r"reach (?P<reach_raw>\S+), sync dist (?P<sync_distance>\S+)"
    ),
    re.compile(
        r"delay (?P<delay_ms>\S+) msec, offset (?P<offset_ms>\S+) msec, "
        r"dispersion (?P<dispersion>\S+), jitter (?P<jitter_ms>\S+) msec"
    ),
    re.compile(r"precision (?P<precision>\S+), version (?P<version>\S+)"),
    re.compile(r"assoc id (?P<assoc_id>\S+), assoc name (?P<assoc_name>.+)"),
    re.compile(
        r"assoc in packets (?P<assoc_in_packets>\S+), "
        r"assoc out packets (?P<assoc_out_packets>\S+), "
        r"assoc error packets (?P<assoc_error_packets>\S+)"
    ),
    re.compile(r"org time (?P<org_time>.+)"),
    re.compile(r"rec time (?P<rec_time>.+)"),
    re.compile(r"xmt time (?P<xmt_time>.+)"),
    re.compile(r"filtdelay\s*=\s*(?P<filtdelay>.+)"),
    re.compile(r"filtoffset\s*=\s*(?P<filtoffset>.+)"),
    re.compile(r"filterror\s*=\s*(?P<filterror>.+)"),
    re.compile(r"minpoll = (?P<minpoll>\S+), maxpoll = (?P<maxpoll>\S+)"),
)
_FLOATS = {
    "root_delay_ms",
    "root_dispersion",
    "sync_distance",
    "delay_ms",
    "offset_ms",
    "dispersion",
    "jitter_ms",
}
_INTS = {
    "stratum",
    "our_poll_interval",
    "peer_poll_interval",
    "version",
    "assoc_id",
    "assoc_in_packets",
    "assoc_out_packets",
    "assoc_error_packets",
    "minpoll",
    "maxpoll",
}


def _value(field: str, raw: str) -> object:
    if field in _INTS:
        return int(raw)
    if field in _FLOATS:
        return float(raw)
    if field in {"filtdelay", "filtoffset", "filterror"}:
        return [float(sample) if present(sample) else None for sample in raw.split()]
    return raw


def _store(entry: dict[str, object], fields: dict[str, str], line: str) -> None:
    for field, raw in fields.items():
        if not present(raw):
            continue
        try:
            value = _value(field, raw)
            if field == "reach_raw":
                add(entry, "reach", int(raw, 8), line)
        except ValueError as exc:
            raise ValueError(f"Invalid NTP value: {line}") from exc
        add(entry, field, value, line)


def _association(header: re.Match[str], body: list[str]) -> Association:
    entry: dict[str, object] = {}
    if present(header[2]):
        entry["configuration"] = header[2]
    status = [
        word.strip() for word in (header[4] or "").split(",") if present(word.strip())
    ]
    if status:
        entry["status"] = status
    _store(entry, {"stratum": header[5]}, header[0])
    for line in body:
        for pattern in _PATTERNS:
            if match := pattern.fullmatch(line):
                _store(entry, match.groupdict(), line)
                break
        else:
            raise ValueError(f"Unexpected NTP detail: {line}")
    return cast(Association, entry)


def _load(line: str) -> CpuLoad:
    match = re.fullmatch(
        r"Load for five secs:\s*(?P<five_seconds_percent>[Nn]/[Aa]%?|[^/\s]+)/"
        r"(?P<five_seconds_interrupt_percent>\S+);\s*"
        r"one minute:\s*(?P<one_minute_percent>\S+);\s*"
        r"five minutes:\s*(?P<five_minutes_percent>\S+)",
        line,
    )
    if not match:
        raise ValueError(f"Invalid CPU load: {line}")
    load: dict[str, int] = {}
    for key, value in match.groupdict().items():
        if present(number := value.removesuffix("%")):
            if not number.isdecimal() or not value.endswith("%"):
                raise ValueError(f"Invalid CPU load: {line}")
            load[key] = int(number)
    return cast(CpuLoad, load)


def _preamble(result: ShowNtpAssociationsDetailResult, rows: list[str]) -> None:
    if rows and rows[0].startswith("Load for "):
        if load := _load(rows.pop(0)):
            result["load"] = load
    if rows and rows[0].startswith("Time source is "):
        source = rows.pop(0).removeprefix("Time source is ")
        if present(source):
            result["time_source"] = source


@register(OS.CISCO_IOSXE, "show ntp associations detail")
class ShowNtpAssociationsDetailParser(
    BaseParser[
        ShowNtpAssociationsDetailResult, "ShowNtpAssociationsDetailResultWithNulls"
    ]
):
    """Parse show ntp associations detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNtpAssociationsDetailResult:
        """Read the reported ntp associations detail data."""
        rows = lines(output, cls.command)
        result = ShowNtpAssociationsDetailResult(associations={})
        _preamble(result, rows)
        for header, body in blocks(rows, _HEADER):
            if not present(header[1]) or not present(header[3]):
                raise ValueError(f"Missing NTP association identifier: {header[0]}")
            peers = result["associations"].setdefault(header[3], {})
            add(peers, header[1], _association(header, body), header[0])
        if not result["associations"]:
            raise ValueError("Missing NTP associations")
        return result
