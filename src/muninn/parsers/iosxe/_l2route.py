"""Shared IOS-XE L2 route table and detail readers."""

import re
from collections.abc import Iterator
from ipaddress import ip_address
from typing import Annotated, TypeVar

from muninn.exceptions import EmptyOutputError
from muninn.os import OS
from muninn.parsers.iosxe._evpn import (
    Fields,
    cells,
    interface,
    lines,
    present,
    read_field,
    records,
)
from muninn.patterns import (
    INTERFACE_NAME,
    MAC_ADDRESS,
    MAC_ADDRESS_RE,
    SEPARATOR_DASH_SPACE_RE,
)
from muninn.schema import SchemaDoc

EthernetTag = Annotated[str, SchemaDoc("Ethernet tag within the EVPN instance.")]
Producer = Annotated[str, SchemaDoc("Route producer name.")]
MacAddress = Annotated[str, SchemaDoc("Advertised MAC address.")]
HostIp = Annotated[str, SchemaDoc("Host IP address bound to the MAC address.")]
RouterIp = Annotated[str, SchemaDoc("Originating router IP address.")]

# The table and detail commands use the same filter arguments in different orders.
TOPOLOGY = r"topology (?P<topology>[\d.:]+)"
PRODUCER = r"producer (?P<producer>[^\s|]+)"
NEXT_HOP = r"next-hop (?P<next_hop>[^\s|]+)"
MAC_FILTER = rf"mac-address (?P<mac_address>{MAC_ADDRESS})"
ESI = r"esi (?P<esi>[a-f0-9.]+)"
HOST_IP = r"host-ip (?P<host_ip>[a-f0-9:.]+)"
ORIGIN_RTR = r"origin-rtr (?P<origin_rtr>[a-f0-9:.]+)"

T = TypeVar("T")
_ECHO = re.compile(r"^\s*(?:[\w.-]+[>#]\s*)?sh(?:ow)? +l2route +evpn +.+", re.I)
_LOCAL = re.compile(rf"({INTERFACE_NAME})( EFP:\d+)?")
_REMOTE = re.compile(r"\S+:\d+ (?:IP:)?([a-fA-F0-9:.]+)(?:\([^)]+\))?")


def producer_routes(
    evis: dict[str, dict[str, dict[str, dict[str, T]]]],
    evi: str,
    tag: str,
    producer: str,
) -> dict[str, T]:
    """Find the routes advertised by a producer in one EVI and Ethernet tag."""
    return evis.setdefault(evi, {}).setdefault(tag, {}).setdefault(producer, {})


def next_hop(value: str) -> str:
    """Expand local interfaces and preserve remote labels and proxy markers."""
    if match := _LOCAL.fullmatch(value):
        return interface(match[1]) + (match[2] or "")
    if match := _REMOTE.fullmatch(value):
        ip_address(match[1])
        return value
    raise ValueError(f"Invalid next hop: {value}")


def _hops(value: str) -> list[str] | None:
    hops = [hop.strip() for hop in value.split(",")]
    if "" in hops:
        raise ValueError(f"Empty next hop: {value}")
    return [next_hop(hop) for hop in hops if present(hop)] or None


def route_cells(line: str, starts: list[int]) -> list[str]:
    """Use divider positions when blanks break the usual one-token fields."""
    tokens = re.findall(r"not (?:set|available)|(?:\S+,\s+)*\S+", line, re.I)
    if len(tokens) >= len(starts):
        return tokens
    return cells(line, starts)


def hop_and_number(value: str) -> tuple[str, str]:
    """Separate an optional hop from the trailing sequence number or bitmap."""
    value = re.sub(r"\bnot (?:set|available)$", "-", value, flags=re.I)
    hop, _, number = value.rpartition(" ")
    if number.isdecimal() or not present(number):
        return hop.rstrip(), number
    return value, ""


def table(output: str, header: str, command: str) -> Iterator[tuple[str, list[int]]]:
    """Require a matching heading and separator, then yield the data rows."""
    rows = (line.expandtabs() for line in lines(_ECHO.sub("", output), aligned=True))
    heading = next(rows, "")
    if " ".join(heading.split()) != header:
        raise ValueError(f"Invalid L2 route header: {heading}")
    divider = next(rows, "")
    starts = [match.start() for match in re.finditer(r"-+", divider)]
    if not SEPARATOR_DASH_SPACE_RE.fullmatch(divider):
        raise ValueError(f"Invalid L2 route divider: {divider}")
    first = next(rows, "")
    if not first:
        raise EmptyOutputError(OS.CISCO_IOSXE.value.name, command)
    yield first, starts
    for row in rows:
        yield row, starts


def mac_rows(
    output: str, command: str, *, with_ip: bool
) -> Iterator[tuple[list[str], list[str]]]:
    """Collect each MAC row with its aligned and backslash-wrapped next hops."""
    suffix = "Host IP Next Hop(s)" if with_ip else "Next Hop(s) Seq Number"
    header = f"EVI ETag Prod Mac Address {suffix}"
    fields: list[str] = []
    hops: list[str] = []
    wrapped = ""
    # Only a new route starts with a numeric EVI. Hop continuations are indented.
    for line, _ in table(output, header, command):
        if line[0].isspace() and not line.lstrip()[0].isdecimal():
            if not fields or (not wrapped and not present(line.strip())):
                raise ValueError(f"Invalid next hop continuation: {line}")
            _append_hop(hops, line.strip(), line)
            wrapped = ""
            continue
        if wrapped:
            raise ValueError(f"Missing wrapped next hop: {wrapped}")
        if fields:
            yield fields, hops
        fields, hop = _mac_row(line, with_ip=with_ip)
        hops = []
        if hop == "\\" and with_ip:
            wrapped = line
        else:
            _append_hop(hops, hop, line)
    if wrapped:
        raise ValueError(f"Missing wrapped next hop: {wrapped}")
    yield fields, hops


def _append_hop(hops: list[str], value: str, line: str) -> None:
    if present(value):
        try:
            hops.append(next_hop(value))
        except ValueError as exc:
            raise ValueError(f"Invalid MAC next hop: {line}") from exc


def _mac_row(line: str, *, with_ip: bool) -> tuple[list[str], str]:
    try:
        evi, tag, producer, mac, *tail = line.split(maxsplit=4)
        rest = tail[0] if tail else ""
        if not (
            evi.isdecimal()
            and tag.isdecimal()
            and present(producer)
            and MAC_ADDRESS_RE.fullmatch(mac)
        ):
            raise ValueError
        if with_ip:
            host, _, hop = rest.partition(" ")
            ip_address(host)
            return [evi, tag, producer, mac, host], hop.lstrip()
        hop, sequence = hop_and_number(rest)
        return [evi, tag, producer, mac, sequence], hop
    except ValueError as exc:
        raise ValueError(f"Invalid MAC route: {line}") from exc


def _identifier(line: str, label: str) -> str:
    key, sep, raw = line.partition(":")
    value = raw.strip()
    if key != label or not sep or not present(value) or len(value.split()) != 1:
        raise ValueError(f"Expected {label}: {line}")
    if label in {"EVPN Instance", "Ethernet Tag"} and not value.isdecimal():
        raise ValueError(f"Invalid {label}: {line}")
    if label == "MAC Address" and not MAC_ADDRESS_RE.fullmatch(value):
        raise ValueError(f"Invalid MAC address: {line}")
    if label in {"Host IP", "Router IP Addr"}:
        try:
            ip_address(value)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {line}") from exc
    return value


def details(
    output: str, identifiers: tuple[str, ...], fields: Fields
) -> Iterator[tuple[list[str], dict[str, object]]]:
    """Separate each route's identifying labels from its optional attributes."""
    labels = ("EVPN Instance", "Ethernet Tag", "Producer Name", *identifiers)
    readers = {**fields, "Next Hop(s)": ("next_hops", _hops)}
    for header, body in records(_ECHO.sub("", output), "EVPN Instance:"):
        lines = [header, *body]
        if len(lines) < len(labels):
            raise ValueError(f"Incomplete L2 route: {lines}")
        keys = [_identifier(lines[i], label) for i, label in enumerate(labels)]
        entry: dict[str, object] = {}
        for line in lines[len(labels) :]:
            read_field(entry, readers, line)
        yield keys, entry
