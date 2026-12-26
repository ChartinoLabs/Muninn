"""Parse IOS-XE forwarding manager interface details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import CELL, add, cli_lines, counter_value, is_placeholder
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_interface_name import (
        ShowPlatformSoftwareInterfaceNameResultWithNulls,
    )

BucketId = Annotated[str, SchemaDoc("EtherChannel load-balancing bucket ID.")]


class VfrEgress(TypedDict, total=False):
    """Virtual fragment reassembly settings."""

    enabled: int | str
    max_reassemblies: int
    max_fragments: int
    timeout: int
    drop_fragments: int
    dscp_bitmap: str
    percentage: int


class Bucket(TypedDict):
    """A load-balancing bucket and its assigned link, when reported."""

    link: NotRequired[str]


class EtherChannel(TypedDict):
    """Member links and the link assigned to each bucket."""

    id: NotRequired[int]
    load_balancing_method: NotRequired[str]
    number_of_member_links: NotRequired[int]
    members: NotRequired[list[str]]
    number_of_buckets: NotRequired[int]
    buckets: NotRequired[dict[BucketId, Bucket]]


class Interface(TypedDict, total=False):
    """Interface parameters and optional feature sections."""

    id: int
    qfp_id: int
    schedules: int
    type: str
    state: str
    snmp_id: int
    mtu: int
    tx_channel_id: int
    rx_channel_id: int
    aom_state: str
    flow_control_id: int
    bandwidth: int
    encap: str
    ip_address: str
    ipv6_address: str
    vfr_egress: VfrEgress
    ipv6_vfr_egress: VfrEgress
    flags: list[str]
    icmp_flags: list[str]
    icmp6_flags: list[str]
    smi_enabled_on_protocols: str
    authenticated_user: str
    frr_linkdown_id: int
    vnet_name: str
    vnet_tag: int
    vnet_extra_information: int
    dirty: str
    aom_dependency_sanity_check: str
    aom_obj_id: int
    qos_trust_type: str
    ether_channel: EtherChannel


class ShowPlatformSoftwareInterfaceNameResult(TypedDict):
    """Forwarding information keyed by canonical interface name."""

    interfaces: dict[InterfaceName, Interface]


_NUMBERS = {
    "ID": "id",
    "QFP ID": "qfp_id",
    "Schedules": "schedules",
    "SNMP ID": "snmp_id",
    "MTU": "mtu",
    "TX channel ID": "tx_channel_id",
    "RX channel ID": "rx_channel_id",
    "Flow control ID": "flow_control_id",
    "bandwidth": "bandwidth",
    "FRR linkdown ID": "frr_linkdown_id",
    "vNet Tag": "vnet_tag",
    "vNet Extra Information": "vnet_extra_information",
    "AOM Obj ID": "aom_obj_id",
}
_LABELS = {
    **_NUMBERS,
    "Name": "name",
    "Type": "type",
    "State": "state",
    "AOM state": "aom_state",
    "encap": "encap",
    "IP Address": "ip_address",
    "IPV6 Address": "ipv6_address",
    "Flags": "flags",
    "ICMP Flags": "icmp_flags",
    "ICMP6 Flags": "icmp6_flags",
    "SMI enabled on protocol(s)": "smi_enabled_on_protocols",
    "Authenticated-user": "authenticated_user",
    "vNet Name": "vnet_name",
    "Dirty": "dirty",
    "AOM dependency sanity check": "aom_dependency_sanity_check",
    "QOS trust type": "qos_trust_type",
}
_VFR = {
    "VFR enabled": "enabled",
    "Max reassemblies": "max_reassemblies",
    "Max fragments": "max_fragments",
    "VFR timeout": "timeout",
    "Drop Fragments": "drop_fragments",
    "Dscp bitmap": "dscp_bitmap",
    "Percentage": "percentage",
}


def _names(value: str) -> list[str]:
    names = []
    for item in value.split(","):
        name = item.strip()
        if is_placeholder(name):
            continue
        if not INTERFACE_NAME_RE.fullmatch(name):
            raise ValueError(f"Invalid member: {value}")
        names.append(canonical_interface_name(name, os=OS.CISCO_IOSXE))
    return names


def _channel(lines: Lines) -> EtherChannel:
    header = lines.expect(
        rf"Ether-Channel ID:\s*{NUMBER},\s*Load-balancing method:\s*(.+)"
    )
    channel = EtherChannel()
    if header[1]:
        channel["id"] = int(header[1])
    if not is_placeholder(header[2]):
        channel["load_balancing_method"] = header[2]
    if (count := lines.number(r"Number of member links:\s*(.+)")) is not None:
        channel["number_of_member_links"] = count
    if members := lines.value(r"Members:\s*(.*)"):
        channel["members"] = _names(lines.comma_list(members))
    if (count := lines.number(r"Number of buckets:\s*(.+)")) is not None:
        channel["number_of_buckets"] = count
    while row := lines.take(rf"ID:\s*(\d+),\s*link:\s*({CELL})?"):
        bucket = Bucket()
        if row[2] and not is_placeholder(row[2]):
            bucket["link"] = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
        add(channel.setdefault("buckets", {}), row[1], bucket, row[0])
    return channel


def _fields(
    rows: list[str], labels: dict[str, str], integers: set[str]
) -> dict[str, str | int]:
    """Split labeled fields, leaving the commas between ICMP flags intact."""
    fields: dict[str, str | int] = {}
    seen: set[str] = set()
    for row in rows:
        for item in re.split(r",\s*(?=[^,:]+:)", row):
            label, sep, text = item.partition(":")
            key = labels.get(label.strip())
            if not sep or not key or key in seen:
                raise ValueError(f"Unexpected or duplicate interface field: {row}")
            seen.add(key)
            value = text.strip()
            if key in integers and (key != "enabled" or value.isdecimal()):
                if (number := counter_value(value, row)) is not None:
                    fields[key] = number
            elif not is_placeholder(value):
                fields[key] = value
    return fields


def _vfr(lines: Lines) -> VfrEgress:
    rows: list[str] = []
    while lines.next_line.partition(":")[0] in _VFR:
        rows.append(lines.rows.popleft())
    if not rows:
        raise ValueError(f"Missing VFR parameters before: {lines.next_line}")
    return cast(
        VfrEgress,
        _fields(rows, _VFR, set(_VFR.values()) - {"dscp_bitmap"}),
    )


def _parameters(rows: list[str]) -> tuple[str, Interface]:
    fields = _fields(rows, _LABELS, set(_NUMBERS.values()))
    if "name" not in fields:
        raise ValueError(f"Missing interface name: {rows[0]}")
    name = canonical_interface_name(str(fields.pop("name")), os=OS.CISCO_IOSXE)
    entry = cast(Interface, fields)
    for key in ("flags", "icmp_flags", "icmp6_flags"):
        if key in fields:
            entry[key] = [
                flag.strip()
                for flag in str(fields[key]).split(",")
                if not is_placeholder(flag.strip())
            ]
    return name, entry


def _interface(lines: Lines) -> tuple[str, Interface]:
    if wrapped := lines.take(r"Name:\s*[^,]+,"):
        lines.rows.appendleft(wrapped[0] + " " + lines.expect(r"ID:.*")[0])
    rows = [lines.expect(r"Name:\s*[^,]+,\s*ID:.*")[0]]
    sections: Interface = {}
    while lines.rows:
        if lines.take("VFR EGRESS:"):
            if "vfr_egress" in sections:
                raise ValueError("Repeated VFR EGRESS:")
            sections["vfr_egress"] = _vfr(lines)
        elif lines.take("IPv6 VFR EGRESS:"):
            if "ipv6_vfr_egress" in sections:
                raise ValueError("Repeated IPv6 VFR EGRESS:")
            sections["ipv6_vfr_egress"] = _vfr(lines)
        elif lines.next_line.startswith("Ether-Channel ID:"):
            sections["ether_channel"] = _channel(lines)
            break
        else:
            rows.append(lines.rows.popleft())
    name, entry = _parameters(rows)
    entry.update(sections)
    return name, entry


@register(
    OS.CISCO_IOSXE,
    r"show platform software interface f0 name (?P<interface>[^\s|]+)",
    doc_template="show platform software interface f0 name <interface>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software interface fp active name (?P<interface>[^\s|]+)",
    doc_template="show platform software interface fp active name <interface>",
)
class ShowPlatformSoftwareInterfaceNameParser(
    BaseParser[
        ShowPlatformSoftwareInterfaceNameResult,
        "ShowPlatformSoftwareInterfaceNameResultWithNulls",
    ]
):
    """Parse forwarding manager interface details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareInterfaceNameResult:
        """Read a named interface and its optional egress and member data."""
        # The capture logger can append a timestamp after the closing prompt.
        output = re.sub(r"\n--- \d\d:\d\d:\d\d ---\s*(?:[\w.-]+[>#]\s*)?\Z", "", output)
        lines = Lines.from_rows(cli_lines(output))
        name, entry = _interface(lines)
        lines.finish()
        return {"interfaces": {name: entry}}
