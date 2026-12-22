"""Parse IOS-XR 'show evpn evi mac detail'."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, TypeVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_evi_mac_detail import (
        ShowEvpnEviMacDetailResultWithNulls,
    )

MacAttribute = Annotated[str, SchemaDoc("MAC entry attribute name.")]
Evi = Annotated[str, SchemaDoc("EVPN instance number.")]
MacAddress = Annotated[str, SchemaDoc("MAC address as printed.")]
BindingAddress = Annotated[
    str,
    SchemaDoc("IP address associated with the MAC address, including `::` when shown."),
]


class MacEntry(TypedDict):
    """MAC route indexed by VPN, MAC and IP address."""

    encapsulation: NotRequired[str]
    nexthop: NotRequired[str]
    label: NotRequired[int | str]
    sid: NotRequired[str]
    attributes: NotRequired[dict[MacAttribute, str | int]]


MacTable = dict[Evi, dict[MacAddress, dict[BindingAddress, MacEntry]]]
_FIELDS = {
    "Ethernet Tag": "ethernet_tag",
    "Multi-paths Resolved": "multipaths_resolved",
    "Multi-paths Internal label": "multipaths_internal_label",
    "Local Static": "local_static",
    "Remote Static": "remote_static",
    "Local Ethernet Segment": "local_ethernet_segment",
    "Remote Ethernet Segment": "remote_ethernet_segment",
    "Local Sequence Number": "local_sequence_number",
    "Remote Sequence Number": "remote_sequence_number",
    "Local Encapsulation": "local_encapsulation",
    "Remote Encapsulation": "remote_encapsulation",
    "Local E-Tree": "local_e_tree",
    "Remote E-Tree": "remote_e_tree",
    "Remote matching E-Tree RT": "remote_matching_e_tree_rt",
    "Local AC-ID": "local_ac_id",
    "Remote AC-ID": "remote_ac_id",
}
MISSING = {"", "none", "-", "n/a"}


def mac_fields(
    entry: MacEntry, hop: str, label: str, encap: str = "", sid: str = ""
) -> None:
    """Read printed route columns."""
    if hop.lower() not in MISSING:
        entry["nexthop"] = canonical_interface_name(hop, os=OS.CISCO_IOSXR)
    if encap.lower() not in MISSING:
        entry["encapsulation"] = encap
    if label.lower() not in MISSING:
        entry["label"] = int(label) if label.isdigit() else label
    if sid.lower() not in MISSING:
        entry["sid"] = sid


def mac_attribute(entry: MacEntry, key: str, value: str) -> None:
    """Read a common MAC detail attribute."""
    if key in _FIELDS and value.lower() not in MISSING:
        entry.setdefault("attributes", {})[_FIELDS[key]] = (
            int(value) if value.isdigit() else value
        )


T = TypeVar("T", bound=MacEntry)


def add_mac(
    rows: dict[str, dict[str, dict[str, T]]], vpn: str, mac: str, ip: str, entry: T
) -> None:
    """Keep distinct IP bindings for the same MAC."""
    if not vpn.isdigit() or not MAC_ADDRESS_RE.fullmatch(mac) or ip.lower() in MISSING:
        raise ValueError(f"Invalid MAC binding: {mac} {ip}")
    bindings = rows.setdefault(vpn, {}).setdefault(mac, {})
    if ip in bindings:
        raise ValueError(f"Repeated MAC binding: {mac} {ip}")
    bindings[ip] = entry


@register(OS.CISCO_IOSXR, r"show evpn evi vpn-id (?P<vpn_id>\d+) mac detail")
@register(OS.CISCO_IOSXR, "show evpn evi mac detail")
class ShowEvpnEviMacDetailParser(
    BaseParser[MacTable, "ShowEvpnEviMacDetailResultWithNulls"]
):
    """Parse evpn evi mac detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> MacTable:
        """Extract evpn evi mac detail data."""
        rows: MacTable = {}
        entry: MacEntry | None = None
        for raw in output.splitlines():
            line = raw.strip()
            if re.match(r"^\d+\s", line):
                vpn, encap, mac, ip, hop, label, sid = line.split()
                entry = MacEntry()
                mac_fields(entry, hop, label, encap, sid)
                add_mac(rows, vpn, mac, ip, entry)
            elif entry is not None:
                key, _, value = line.partition(":")
                mac_attribute(entry, key.strip(), value.strip())
        if not rows and "MAC address" not in output:
            raise ValueError("Missing MAC table")
        return rows
