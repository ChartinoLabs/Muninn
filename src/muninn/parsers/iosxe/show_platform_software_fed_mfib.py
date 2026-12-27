"""Parse IOS-XE FED multicast forwarding entries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fed_ifm import interface_name
from muninn.parsers.iosxe._fed_mcast import (
    COOKIE,
    FSET,
    Asic,
    Mvrf,
    asic_ids,
    asic_sections,
    interface_cells,
    unique_label,
)
from muninn.parsers.iosxe._fields import CELL, add, blocks, cli_lines, is_placeholder
from muninn.parsers.iosxe._multicast import read_fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import GroupAddress, SchemaDoc, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_mfib import (
        ShowPlatformSoftwareFedMfibResultWithNulls,
    )


AdjacencyId = Annotated[str, SchemaDoc("OIF adjacency ID.")]


class Oif(TypedDict, total=False):
    """Interface and forwarding flags from an OIF row."""

    interface: str
    parent_if: str
    hw_flag: str
    flags: list[str]
    intf_type: str
    msg_type: str


class Hardware(TypedDict, total=False):
    """Per-ASIC multicast and reverse path forwarding objects."""

    ip_mcid_oid: str
    cookie_urid: str
    rpf_port_oid: str
    punt_on_rpf_fail: int | str
    punt_and_forward: int | str
    use_rpfid: int | str
    rpfid: str
    enable_rpf_check: int | str


class Route(TypedDict, total=False):
    """One multicast source and group, including hardware details when shown."""

    attrs: list[str]
    hw_flag: list[str]
    mlist_flags: list[str]
    mlist_hndl: str
    mlist_id: str
    mlist_urid: str
    fset_urid: str
    fset_hash: str
    fset_aux_urid: str
    rpf_adjacency_id: str
    cpu_credit: int
    total_packets: int
    approx_pps: int
    stats_mode: str
    ec_seed: int
    npi_mroute_ent: str
    svi_fwd_ifs: int
    ios_f_ifs: int
    mlist_f_ifs: int
    oif_count: int
    oif_details: dict[AdjacencyId, Oif]
    gid: str
    mcid_oid: dict[Asic, str]
    hardware_info: dict[Asic, Hardware]


class ShowPlatformSoftwareFedMfibResult(TypedDict):
    """MFIB routes by multicast VRF, group, and source, including wildcard sources."""

    mvrfs: dict[Mvrf, dict[GroupAddress, dict[SourceAddress, Route]]]


_HEADER = r"Mvrf:\s*(\S+)\s+\(\s*([^,\s]+),\s*([^\s)]+)\s*\)\s+Attrs:\s*(.*)"
_FIELDS = (
    r"Hw Flag\s*:\s*(?P<hw_flag>.*)",
    r"Mlist Flags\s*:\s*(?P<mlist_flags>.*)",
    rf"Mlist_hndl\s*\(Id\)\s*:\s*(?P<mlist_hndl>{CELL})\s+"
    rf"\(\s*(?P<mlist_id>{CELL})\s*\)",
    rf"Mlist_hndl\s*:\s*(?P<mlist_hndl>{CELL})",
    rf"Mlist Urid\s*:\s*(?P<mlist_urid>{CELL})",
    FSET,
    rf"Fset Aux Urid\s*:\s*(?P<fset_aux_urid>{CELL})",
    rf"RPF Adjacency ID\s*:\s*(?P<rpf_adjacency_id>{CELL})",
    r"CPU Credit\s*:\s*(?P<cpu_credit>.+)",
    r"Total Packets(?:\[StatsMode\])?\s*:\s*(?P<total_packets>.+?)\s+"
    r"\(\s*(?P<approx_pps>.+?) pps approx\.\)(?:\s*\[\s*(?P<stats_mode>[^]]+)\])?",
    r"Ec_seed\s*:\s*(?P<ec_seed>.+)",
    rf"npi_mroute_ent\s*:\s*(?P<npi_mroute_ent>{CELL})",
    r"svi_fwd_ifs\s*:\s*(?P<svi_fwd_ifs>.+)",
    rf"ios_f_ifs/mlist_f_ifs\s*:\s*(?P<ios_f_ifs>{NUMBER})/(?P<mlist_f_ifs>{NUMBER})",
    r"OIF Count\s*:\s*(?P<oif_count>.+)",
    rf"GID\s*:\s*(?P<gid>{CELL})",
)
_NUMBERS = {
    "cpu_credit",
    "total_packets",
    "approx_pps",
    "ec_seed",
    "svi_fwd_ifs",
    "ios_f_ifs",
    "mlist_f_ifs",
    "oif_count",
}
_HARDWARE = (
    rf"IP MCID OID\s*:\s*(?P<ip_mcid_oid>{CELL})" + COOKIE,
    rf"RPF PORT OID\s*:\s*(?P<rpf_port_oid>{CELL})",
    rf"punt_on_rpf_fail\s*:\s*(?P<punt_on_rpf_fail>{CELL})",
    rf"punt_and_forward\s*:\s*(?P<punt_and_forward>{CELL})",
    rf"use_rpfid\s*:\s*(?P<use_rpfid>{CELL})",
    rf"rpfid\s*:\s*(?P<rpfid>{CELL})",
    rf"enable_rpf_check\s*:\s*(?P<enable_rpf_check>{CELL})",
)


def _oifs(lines: Lines) -> dict[str, Oif]:
    heading = lines.expect(
        r"AdjID\s+Interface\s+ParentIf\s+HwFlag\s+Flags(?:\s+IntfType\s+MsgType)?"
    )
    entries: dict[str, Oif] = {}
    while lines.next_line.startswith("0x"):
        line = lines.rows.popleft()
        values = interface_cells(heading[0], line, lines)
        if not re.fullmatch(r"0x[\da-fA-F]+", values[0]) or not any(values[1:]):
            raise ValueError(f"Invalid OIF: {line}")
        add(entries, values[0], _oif(values), line)
    return entries


def _oif(values: list[str]) -> Oif:
    item = Oif()
    if values[1]:
        item["interface"] = interface_name(values[1])
    if values[2]:
        item["parent_if"] = interface_name(values[2])
    if not is_unset(values[3]):
        item["hw_flag"] = values[3]
    if len(values) == 7:
        if values[5].strip("-") and not is_unset(values[5]):
            item["intf_type"] = values[5]
        if not is_unset(values[6]):
            item["msg_type"] = values[6]
    if not is_unset(values[4]):
        item["flags"] = values[4].split()
    return item


def _hardware(lines: list[str]) -> Hardware:
    fields: dict[str, object] = {}
    seen: set[str] = set()
    for line in lines:
        unique_label(line, seen)
        read_fields(fields, line, _HARDWARE, set())
    for key in (
        "punt_on_rpf_fail",
        "punt_and_forward",
        "use_rpfid",
        "enable_rpf_check",
    ):
        value = fields.get(key)
        if isinstance(value, str) and value.isdecimal():
            fields[key] = int(value)
    return cast(Hardware, fields)


def _route(attrs: str, rows: list[str]) -> Route:
    fields: dict = {}
    if not is_placeholder(attrs):
        fields["attrs"] = attrs.split()
    rows, sections = asic_sections(rows, "Hardware Info ASIC", _hardware)
    seen: set[str] = set()
    lines = Lines("\n".join(rows))
    while lines.rows:
        line = lines.rows.popleft()
        unique_label(line, seen)
        if line == "OIF Details:":
            add(fields, "oif_details", _oifs(lines), line)
        elif match := re.fullmatch(rf"MCID OID Asic\[(\d+)\]\s*:\s*({CELL})", line):
            asic_ids(fields, "mcid_oid", match)
        else:
            read_fields(fields, line, _FIELDS, _NUMBERS)
    if sections:
        fields["hardware_info"] = sections
    for key in ("hw_flag", "mlist_flags"):
        if key in fields:
            fields[key] = fields[key].split()
    return cast(Route, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?P<ip_type>ip|ipv6) mfib "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+)",
    doc_template="show platform software fed switch <switch> <ip-type> mfib <group>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) "
    r"(?P<ip_type>ip|ipv6) mfib "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+)",
    doc_template="show platform software fed <mode> <ip-type> mfib <group>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipv6 mfib "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+) detail",
    doc_template=(
        "show platform software fed switch <switch> ipv6 mfib <group> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?P<ip_type>ip|ipv6) mfib vrf (?P<vrf_name>[^\s|]+) "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+)",
    doc_template=(
        "show platform software fed switch <switch> <ip-type> mfib vrf "
        "<vrf-name> <group>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?P<ip_type>ip|ipv6) mfib vrf (?P<vrf_name>[^\s|]+) "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+) detail",
    doc_template=(
        "show platform software fed switch <switch> <ip-type> mfib vrf "
        "<vrf-name> <group> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip mfib vrf "
    r"(?P<vrf_name>[^\s|]+) "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+) detail",
    doc_template=(
        "show platform software fed <mode> ip mfib vrf <vrf-name> <group> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?P<ip_type>ip|ipv6) mfib "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+) "
    r"(?P<source>(?!detail\b)[^\s|]+)",
    doc_template=(
        "show platform software fed switch <switch> <ip-type> mfib <group> <source>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) "
    r"(?P<ip_type>ip|ipv6) mfib "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+) "
    r"(?P<source>(?!detail\b)[^\s|]+)",
    doc_template="show platform software fed <mode> <ip-type> mfib <group> <source>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?P<ip_type>ip|ipv6) mfib "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+) "
    r"(?P<source>(?!detail\b)[^\s|]+) detail",
    doc_template=(
        "show platform software fed switch <switch> <ip-type> mfib <group> "
        "<source> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) "
    r"(?P<ip_type>ip|ipv6) mfib "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+) "
    r"(?P<source>(?!detail\b)[^\s|]+) detail",
    doc_template=(
        "show platform software fed <mode> <ip-type> mfib <group> <source> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?P<ip_type>ip|ipv6) mfib vrf (?P<vrf_name>[^\s|]+) "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+) "
    r"(?P<source>(?!detail\b)[^\s|]+)",
    doc_template=(
        "show platform software fed switch <switch> <ip-type> mfib vrf "
        "<vrf-name> <group> <source>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) "
    r"(?P<ip_type>ip|ipv6) mfib vrf (?P<vrf_name>[^\s|]+) "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+) "
    r"(?P<source>(?!detail\b)[^\s|]+)",
    doc_template=(
        "show platform software fed <mode> <ip-type> mfib vrf <vrf-name> "
        "<group> <source>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?P<ip_type>ip|ipv6) mfib vrf (?P<vrf_name>[^\s|]+) "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+) "
    r"(?P<source>(?!detail\b)[^\s|]+) detail",
    doc_template=(
        "show platform software fed switch <switch> <ip-type> mfib vrf "
        "<vrf-name> <group> <source> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) "
    r"(?P<ip_type>ip|ipv6) mfib vrf (?P<vrf_name>[^\s|]+) "
    r"(?P<group>(?!count\b|summary\b|vrf\b|detail\b)[^\s|]+) "
    r"(?P<source>(?!detail\b)[^\s|]+) detail",
    doc_template=(
        "show platform software fed <mode> <ip-type> mfib vrf <vrf-name> "
        "<group> <source> detail"
    ),
)
class ShowPlatformSoftwareFedMfibParser(
    BaseParser[
        ShowPlatformSoftwareFedMfibResult, "ShowPlatformSoftwareFedMfibResultWithNulls"
    ]
):
    """Read FED multicast forwarding entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedMfibResult:
        """Parse multicast forwarding entries."""
        result = ShowPlatformSoftwareFedMfibResult(mvrfs={})
        for header, rows in blocks(cli_lines(output), _HEADER):
            vrf, source, group, attrs = header.groups()
            sources = result["mvrfs"].setdefault(vrf, {}).setdefault(group, {})
            add(sources, source, _route(attrs, rows), header[0])
        if not result["mvrfs"]:
            raise ValueError("Missing multicast routes")
        return result
