"""Parse IOS-XE FED MATM MAC tables and per-address details."""

import re
from bisect import bisect_right
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

from ._fed_l2 import MODE, MODE_DOC, SWITCH, SWITCH_DOC, MacAddress, entry
from ._fed_punt import HEX, Asic, report, values
from ._fields import CELL, add, counter_value, is_placeholder
from ._security import PLACEHOLDER, Lines
from ._timing import interface

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_matm_mac_table import (
        ShowPlatformSoftwareFedMatmMacTableResultWithNulls,
    )


TypeName = Annotated[str, SchemaDoc("MATM address type name.")]


class Software(TypedDict, total=False):
    """Layer 2 service port identifiers in software."""

    l2_service_port_oid: str
    l2_service_port_gid: str


class Hardware(TypedDict, total=False):
    """Hardware forwarding indices or service port object details."""

    htm_handle: str
    mvid: str
    gpn: int
    si: str
    ri: str
    di: str
    pmap: str
    pmap_intf: str
    age_value: int
    age_remaining: int
    l2_service_port_oid: str
    l2_service_port_gid: str
    port_type: str
    stp_type: str
    vlan_bd_oid: str
    vlan_bd_gid: str
    ethernet_port_oid: str
    system_port_oid: str
    system_port_gid: str
    spa_port_oid: str
    spa_port_gid: str


class NplHardware(TypedDict, total=False):
    """NPL relay, destination, and interface information."""

    mac_address: str
    relay_id: str
    tag_type: str
    destination_id: str
    interface_details: str


class MacEntry(TypedDict, total=False):
    """MAC attributes, destination, and optional per-ASIC details."""

    type: str
    seq: int
    ec_bi: int
    flags: str
    mac_handle: str
    si_handle: str
    ri_handle: str
    di_handle: str
    aging_time_seconds: int
    total_elapsed_time_seconds: int
    interface: str
    vtep: str
    adj_id: str
    con: bool
    platform_software: dict[Asic, Software]
    platform_hardware: dict[Asic, Hardware]
    npl_hardware: NplHardware


class Summary(TypedDict, total=False):
    """Counts of special address types."""

    secure_addresses: int
    drop_addresses: int
    lisp_local_addresses: int
    lisp_remote_addresses: int


class ShowPlatformSoftwareFedMatmMacTableResult(TypedDict):
    """MAC addresses by VLAN, reported totals, and type masks."""

    vlans: dict[VlanId, dict[MacAddress, MacEntry]]
    total_mac_addresses: NotRequired[int]
    summary: NotRequired[Summary]
    types: NotRequired[dict[TypeName, str]]


_HEADER = (
    r"VLAN\s+MAC\s+Type\s+Seq#\s+EC_Bi\s+Flags\s+"
    r"(machandle\s+siHandle\s+riHandle\s+diHandle\s+)?"
    r"\*a_time\s+\*e_time\s+ports\s+Con"
)
_SOFTWARE = "=+platform software details =+"
_HARDWARE = "=+platform hardware details =+"
_NPL = "=+ NPL Hardware Information =+"
_SERVICE = {
    "L2 Service Port OID": "l2_service_port_oid",
    "L2 Service Port GID": "l2_service_port_gid",
}
_OBJECT = {
    **_SERVICE,
    "Age Value": "age_value",
    "Age Remaining": "age_remaining",
    "Port Type": "port_type",
    "STP Type": "stp_type",
    "VLAN(BD) OID": "vlan_bd_oid",
    "VLAN(BD) GID": "vlan_bd_gid",
    "Ethernet Port OID": "ethernet_port_oid",
    "System Port OID": "system_port_oid",
    "System Port GID": "system_port_gid",
    "SPA Port OID": "spa_port_oid",
    "SPA Port GID": "spa_port_gid",
}


def _object(lines: Lines, labels: dict[str, str]) -> dict[str, object]:
    fields: dict[str, object] = {}
    seen: set[str] = set()
    while lines.rows:
        if lines.take("-+ L2 Service port OID Info -+"):
            lines.expect("L2 Service Port Object")
            continue
        row = lines.take(r"(.+?)\.{2,}\[(.*)\]") or lines.take(
            r"((?:Port|STP) Type):\s*(.*)"
        )
        if not row:
            break
        key = labels.get(row[1])
        if not key or key in seen:
            raise ValueError(f"Invalid or repeated service port field: {row[0]}")
        seen.add(key)
        value = row[2].strip()
        if not is_placeholder(value):
            fields[key] = (
                counter_value(value, row[0])
                if key in {"age_value", "age_remaining"}
                else value
            )
    if not seen:
        raise ValueError(f"Missing service port data before: {lines.next_line}")
    return fields


def _indices(lines: Lines) -> Hardware:
    fields: dict[str, object] = {}
    if handle := lines.take(
        rf"htm-handle = (?P<htm_handle>{CELL}) MVID = (?P<mvid>{CELL}) "
        rf"gpn = (?P<gpn>{CELL})"
    ):
        fields.update(values(handle, "gpn"))
    indices = lines.expect(
        rf"SI = (?P<si>{CELL}) RI = (?P<ri>{CELL}) DI = (?P<di>{CELL})"
    )
    fields.update(values(indices))
    bitmap = lines.take(
        rf"DI = ({CELL}) pmap = ({HEX}\s+{HEX}|{PLACEHOLDER})"
        rf"(?: pmap_intf : \[({INTERFACE_NAME}|{PLACEHOLDER})\])?"
    )
    if not bitmap:
        return cast(Hardware, fields)
    if not is_placeholder(bitmap[1]):
        if fields.setdefault("di", bitmap[1]) != bitmap[1]:
            raise ValueError(f"Conflicting DI: {bitmap[0]}")
    if not is_placeholder(bitmap[2]):
        fields["pmap"] = bitmap[2]
    if bitmap[3] and not is_placeholder(bitmap[3]):
        fields["pmap_intf"] = interface(bitmap[3])
    return cast(Hardware, fields)


def _npl(lines: Lines) -> NplHardware:
    mac = lines.expect(rf"MAC address:\s*({MAC_ADDRESS})")
    relay = lines.expect(rf"Relay ID:\s*(?P<relay_id>{CELL})")
    tag = lines.expect(
        rf"Tag Type:\s*(?P<tag_type>.+?), Destination ID (?P<destination_id>{CELL})"
    )
    fields = cast(NplHardware, {"mac_address": mac[1], **values(relay), **values(tag)})
    if port := lines.value(rf"Interface Details:\s*({INTERFACE_NAME}|{PLACEHOLDER})"):
        fields["interface_details"] = interface(port)
    return fields


def _details(lines: Lines, row: MacEntry) -> None:
    if lines.take(_SOFTWARE):
        software: dict[str, Software] = {}
        while asic := lines.take(r"ASIC \[(\d+)\]:"):
            add(software, asic[1], cast(Software, _object(lines, _SERVICE)), asic[0])
        if not software:
            raise ValueError(f"Missing software ASIC before: {lines.next_line}")
        row["platform_software"] = software
    if lines.take(_HARDWARE):
        hardware: dict[str, Hardware] = {}
        while asic := lines.take(r"(?:ASIC \[(\d+)\]:|Asic: (\d+))"):
            data = (
                cast(Hardware, _object(lines, _OBJECT)) if asic[1] else _indices(lines)
            )
            add(hardware, asic[1] or asic[2], data, asic[0])
        if not hardware:
            raise ValueError(f"Missing hardware ASIC before: {lines.next_line}")
        row["platform_hardware"] = hardware
    if lines.take(_NPL):
        row["npl_hardware"] = _npl(lines)


_MAC_CELL = re.compile(rf"VTEP\s+{CELL}\s+adj_id\s+{CELL}|{CELL}")
_FOOTERS = ("Total Mac ", "Summary:", "*a_time=", "Type:")


def _mac_cells(line: str, header: str) -> list[str]:
    words = list(_MAC_CELL.finditer(line))
    cells = [word[0] for word in words]
    width = len(header.split())
    if len(cells) >= width or len(cells) < 3:
        return cells
    if joined := re.fullmatch(rf"({INTERFACE_NAME})(?i:(yes|no))", cells[-1]):
        return [*cells[:-1], joined[1], joined[2]]
    # Detail rows can end in the elapsed time and Con with no port between.
    if (
        len(cells) == width - 1
        and words[-1].start() - words[-2].end()
        >= header.index("Con") - header.index("ports")
        and cells[-1].lower() in {"yes", "no"}
    ):
        cells.insert(-1, "")
        return cells
    # Type can extend left to the end of the dotted MAC. The remaining
    # columns are separated by the gaps preceding their labels.
    starts = [col.start() for col in re.finditer(r"\S+", header)]
    starts[2] = starts[1] + 15
    cells = [""] * len(starts)
    for word in words:
        index = bisect_right(starts, word.start()) - 1
        if cells[index]:
            raise ValueError(f"Misaligned MATM MAC entry: {line}")
        cells[index] = word[0]
    return cells


def _mac(line: str, header: re.Match[str]) -> tuple[str, str, MacEntry]:
    keys = "type seq ec_bi flags "
    if header[1]:
        keys += "mac_handle si_handle ri_handle di_handle "
    keys += "aging_time_seconds total_elapsed_time_seconds con"
    cells = _mac_cells(line, header[0])
    if (
        len(cells) != len(keys.split()) + 3
        or not cells[0].isdecimal()
        or not re.fullmatch(MAC_ADDRESS, cells[1])
    ):
        raise ValueError(f"Invalid MATM MAC entry: {line}")
    port = cells.pop(-2)
    row = entry(MacEntry, keys, cells[2:], line)
    if remote := re.fullmatch(
        rf"VTEP\s+(?P<vtep>{IPV4_ADDRESS}|{PLACEHOLDER})\s+adj_id\s+"
        rf"(?P<adj_id>\d+|{PLACEHOLDER})",
        port,
    ):
        row.update(cast(MacEntry, values(remote)))
    elif not is_placeholder(port):
        if not re.fullmatch(INTERFACE_NAME, port):
            raise ValueError(f"Invalid MATM destination: {line}")
        row["interface"] = interface(port)
    return cells[0], cells[1], row


def _types(lines: Lines) -> dict[str, str]:
    masks: dict[str, str] = {}
    while lines.rows:
        line = lines.rows.popleft()
        cells = line.split()
        if len(cells) % 2:
            raise ValueError(f"Invalid MATM type legend: {line}")
        for label, mask in zip(cells[::2], cells[1::2], strict=True):
            if not re.fullmatch(r"\w+", label) or not re.fullmatch(HEX, mask):
                raise ValueError(f"Invalid MATM type legend: {line}")
            add(masks, label, mask, line)
    if not masks:
        raise ValueError("Missing MATM type masks")
    return masks


def _totals(lines: Lines, result: ShowPlatformSoftwareFedMatmMacTableResult) -> None:
    total = lines.number(r"Total Mac number of addresses::\s*(.+)")
    if total is not None:
        result["total_mac_addresses"] = total
    if lines.take("Summary:"):
        summary: dict[str, int] = {}
        seen: set[str] = set()
        while row := lines.take(r"Total number of (.+? addresses)::\s*(.*)"):
            key = "_".join(row[1].split())
            if key not in Summary.__annotations__ or key in seen:
                raise ValueError(f"Invalid or duplicate MATM summary row: {row[0]}")
            seen.add(key)
            if (value := counter_value(row[2], row[0])) is not None:
                summary[key] = value
        if not seen:
            raise ValueError(f"Missing MATM summary before: {lines.next_line}")
        result["summary"] = cast(Summary, summary)
    lines.take(r"\*a_time=aging_time\(secs\)\s+\*e_time=total_elapsed_time\(secs\)")
    if lines.take("Type:"):
        result["types"] = _types(lines)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"matm macTable vlan (?P<vlan>\d+) mac (?P<mac>[^\s|]+) detail",
    doc_template=SWITCH_DOC + "matm macTable vlan <vlan> mac <mac> detail",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"matm macTable vlan (?P<vlan>\d+) mac (?P<mac>[^\s|]+) detail",
    doc_template=MODE_DOC + "matm macTable vlan <vlan> mac <mac> detail",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"matm macTable vlan (?P<vlan>\d+) mac (?P<mac>[^\s|]+)",
    doc_template=SWITCH_DOC + "matm macTable vlan <vlan> mac <mac>",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"matm macTable vlan (?P<vlan>\d+) mac (?P<mac>[^\s|]+)",
    doc_template=MODE_DOC + "matm macTable vlan <vlan> mac <mac>",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"matm macTable vlan (?P<vlan>\d+)",
    doc_template=SWITCH_DOC + "matm macTable vlan <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"matm macTable vlan (?P<vlan>\d+)",
    doc_template=MODE_DOC + "matm macTable vlan <vlan>",
)
@register(
    OS.CISCO_IOSXE, SWITCH + r"matm macTable", doc_template=SWITCH_DOC + "matm macTable"
)
@register(
    OS.CISCO_IOSXE, MODE + r"matm macTable", doc_template=MODE_DOC + "matm macTable"
)
class ShowPlatformSoftwareFedMatmMacTableParser(
    BaseParser[
        ShowPlatformSoftwareFedMatmMacTableResult,
        "ShowPlatformSoftwareFedMatmMacTableResultWithNulls",
    ]
):
    """Parse FED MATM MAC tables and per-address details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedMatmMacTableResult:
        """Read MATM MAC tables and per-address details."""
        lines = report(output)
        vlans: dict[str, dict[str, MacEntry]] = {}
        if header := lines.take(_HEADER):
            while lines.rows and not lines.next_line.startswith(_FOOTERS):
                line = lines.rows.popleft()
                if tail := lines.take(rf"(?:{INTERFACE_NAME}\s+)?(?i:yes|no)"):
                    line += " " + tail[0]
                vlan, mac, row = _mac(line, header)
                add(vlans.setdefault(vlan, {}), mac, row, line)
                _details(lines, row)
        result = ShowPlatformSoftwareFedMatmMacTableResult(vlans=vlans)
        _totals(lines, result)
        lines.finish()
        if not vlans and result.get("total_mac_addresses") != 0:
            raise ValueError("Missing MAC entries")
        return result
