"""Parse IOS-XE 'show l2vpn evpn mac detail' output."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import (
    Fields,
    add,
    interface,
    present,
    read_field,
    records,
)
from muninn.parsers.iosxe.show_l2vpn_evpn_mac import AdvertisedAddress
from muninn.patterns import INTERFACE_NAME_RE, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_mac_detail import EvpnDetailTableWithNulls


class DuplicationDetection(TypedDict):
    """MAC or IP duplication status or active move counter and timer."""

    status: NotRequired[str]
    moves: NotRequired[int]
    limit: NotRequired[int]
    timer_expires_in: NotRequired[str]


class AddressDetail(TypedDict):
    """Details of an advertised MAC address or an IP to MAC binding."""

    state: NotRequired[str]
    vlan: NotRequired[int]
    bridge_domain: NotRequired[int]
    mac_address: NotRequired[str]
    esi: NotRequired[str]
    ether_tag: NotRequired[int]
    next_hops: NotRequired[list[str]]
    local_address: NotRequired[str]
    sequence_number: NotRequired[int]
    mac_only_present: NotRequired[str]
    mac_duplication_detection: NotRequired[DuplicationDetection]
    ip_duplication_detection: NotRequired[DuplicationDetection]
    last_local_mac_sent: NotRequired[str]
    label2_included: NotRequired[str]


class EvpnDetailTable(TypedDict):
    """Advertisement details by EVI and advertised address."""

    evis: dict[Evi, dict[AdvertisedAddress, AddressDetail]]


_FIELDS: Fields = {
    "Vlan": ("vlan", int),
    "Bridge Domain": ("bridge_domain", int),
    "Ethernet Segment": ("esi", str),
    "Ethernet Tag ID": ("ether_tag", int),
    "Local Address": ("local_address", str),
    "Sequence Number": ("sequence_number", int),
}
_MAC_FIELDS: Fields = {**_FIELDS, "MAC only present": ("mac_only_present", str)}
_IP_FIELDS: Fields = {
    **_FIELDS,
    "MAC Address": ("mac_address", str),
    "Last Local MAC sent": ("last_local_mac_sent", str),
    "Label2 included": ("label2_included", str),
}
_HOP = re.compile(r"(\S+:\d+)\s+(\S+)((?: service instance \d+)?(?: \([^)]+\))?)")


def _hop(value: str) -> str:
    match = _HOP.fullmatch(value)
    if not match:
        raise ValueError(f"Invalid EVPN next hop: {value}")
    prefix, destination, suffix = match.groups()
    if INTERFACE_NAME_RE.fullmatch(destination):
        destination = interface(destination)
    else:
        try:
            ip_address(destination)
        except ValueError as exc:
            raise ValueError(f"Invalid EVPN next hop: {value}") from exc
    return f"{prefix} {destination}{suffix}"


def _detection(value: str, kind: str, line: str) -> DuplicationDetection:
    if not value.startswith(f"{kind} moves "):
        return {"status": value}
    match = re.fullmatch(rf"{kind} moves (\S+), limit (\S+)", value)
    if not match:
        raise ValueError(f"Invalid duplication counters: {line}")
    detection = DuplicationDetection()
    try:
        if present(match[1]):
            detection["moves"] = int(match[1])
        if present(match[2]):
            detection["limit"] = int(match[2])
    except ValueError as exc:
        raise ValueError(f"Invalid duplication counters: {line}") from exc
    return detection


def _details(body: list[str], kind: str) -> AddressDetail:
    entry: dict[str, object] = {}
    fields = _MAC_FIELDS if kind == "MAC" else _IP_FIELDS
    detection: DuplicationDetection | None = None
    hops: list[str] | None = None
    for line in body:
        if hops is not None and _HOP.fullmatch(line):
            hops.append(_hop(line))
            continue
        hops = None
        if detection is not None and line.startswith("Timer expires in "):
            timer = line.removeprefix("Timer expires in ")
            if present(timer):
                detection["timer_expires_in"] = timer
            detection = None
            continue
        detection = None
        label, sep, raw = line.partition(":")
        value = raw.strip()
        if sep and label == "Next Hop(s)":
            if present(value):
                hops = [_hop(value)]
                add(entry, "next_hops", hops, line)
        elif sep and label == f"{kind} Duplication Detection":
            if present(value):
                detection = _detection(value, kind, line)
                add(entry, f"{kind.lower()}_duplication_detection", detection, line)
        else:
            read_field(entry, fields, line)
    return cast(AddressDetail, entry)


def _address(header: str, kind: str) -> tuple[str, str | None]:
    match = re.fullmatch(rf"{kind} Address:\s+(\S+)(?: \((.+)\))?", header)
    if not match:
        raise ValueError(f"Invalid EVPN address: {header}")
    if kind == "IP":
        try:
            ip_address(match[1])
        except ValueError as exc:
            raise ValueError(f"Invalid EVPN IP address: {header}") from exc
    elif not MAC_ADDRESS_RE.fullmatch(match[1]):
        raise ValueError(f"Invalid EVPN MAC address: {header}")
    return match[1], match[2]


def parse_details(output: str, kind: str) -> EvpnDetailTable:
    """Read MAC or IP advertisement blocks with their wrapped next hops."""
    result = EvpnDetailTable(evis={})
    for header, body in records(output, f"{kind} Address:"):
        address, state = _address(header, kind)
        match = re.fullmatch(r"EVPN Instance:\s+(\d+)", body[0]) if body else None
        if not match:
            raise ValueError(f"Missing EVPN instance for {header}: {body[:1]}")
        entry = _details(body[1:], kind)
        if state and present(state):
            entry["state"] = state
        add(result["evis"].setdefault(match[1], {}), address, entry, header)
    return result


@register(OS.CISCO_IOSXE, "show l2vpn evpn mac detail")
class ShowL2vpnEvpnMacDetailParser(
    BaseParser[EvpnDetailTable, "EvpnDetailTableWithNulls"]
):
    """Parse EVPN MAC advertisement details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MAC, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> EvpnDetailTable:
        """Read MAC addresses and their forwarding information."""
        return parse_details(output, "MAC")
