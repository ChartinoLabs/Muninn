"""Parse IOS-XE FED outgoing interface set entries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_ifm import entry, interface_name
from muninn.parsers.iosxe._fed_mcast import (
    Asic,
    Mvrf,
    asic_ids,
    interface_cells,
    read_attribute,
    unique_label,
)
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    blocks,
    cli_lines,
    is_placeholder,
)
from muninn.parsers.iosxe._multicast import read_fields
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    GroupAddress,
    InterfaceName,
    SchemaDoc,
    SourceAddress,
    VlanId,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_oifset_entries import (
        ShowPlatformSoftwareFedOifsetEntriesResultWithNulls,
    )


Urid = Annotated[str, SchemaDoc("Forwarding set URID.")]
AdjacencyId = Annotated[str, SchemaDoc("Outgoing adjacency ID.")]
ObjectId = Annotated[str, SchemaDoc("Hardware port or multicast group object ID.")]
MemberType = Annotated[str, SchemaDoc("Hardware member type.")]
UserType = Annotated[str, SchemaDoc("Forwarding set user type.")]


class VirtualPort(TypedDict):
    """Virtual port membership and per-ASIC access circuit objects."""

    number: int
    interface: NotRequired[str]
    physical_interface: NotRequired[str]
    flags: NotRequired[list[str]]
    hw_flags: NotRequired[list[str]]
    l2_ac_oid: NotRequired[dict[Asic, str]]


class PortObjects(TypedDict, total=False):
    """Port and next-hop object IDs."""

    l3_port_oid: str
    port_oid: str
    nh_oid: str


class MioItem(TypedDict):
    """Outgoing interface and its referenced objects."""

    number: int
    interface: NotRequired[str]
    physical_if: NotRequired[str]
    if_type: NotRequired[str]
    flags: NotRequired[list[str]]
    mio: NotRequired[str]
    parent: NotRequired[str]
    child_repl: NotRequired[str]
    child_repl_hash: NotRequired[str]
    adj_obj: NotRequired[str]
    asics: NotRequired[dict[Asic, PortObjects]]


class SvlLink(TypedDict, total=False):
    """StackWise Virtual link."""

    idx: str
    port: str
    gid: str


class Member(TypedDict):
    """Position and optional Layer 3 port for one hardware multicast member."""

    index: int
    cookie_urid: NotRequired[str]
    l3_port: NotRequired[str]


class Users(TypedDict, total=False):
    """User URIDs grouped by the VLAN or multicast route in the user record."""

    vlans: dict[UserType, dict[AddressFamily, dict[VlanId, str]]]
    groups: dict[UserType, dict[VlanId, dict[GroupAddress, str]]]
    routes: dict[UserType, dict[Mvrf, dict[GroupAddress, dict[SourceAddress, str]]]]


class Fset(TypedDict, total=False):
    """Set identity, port counts, outgoing interfaces, hardware members, and users."""

    type: str
    state: str
    md5: str
    parent_urid: str
    remote_port_count: int
    svi_port_count: int
    users_count: int
    vp_oif_count: int
    vp_interfaces: dict[InterfaceName, VirtualPort]
    mioitem_count: int
    mioitems: dict[AdjacencyId, MioItem]
    fset_gid: str
    fset_mcid_gid: str
    fset_svl_link: SvlLink
    mcid_oid: dict[Asic, str]
    hw_l2_mcg_asics: list[str]
    hw_ip_mcg_info: dict[Asic, dict[MemberType, dict[ObjectId, Member]]]
    users: Users


class ShowPlatformSoftwareFedOifsetEntriesResult(TypedDict):
    """Layer 2 and Layer 3 multicast sets by URID."""

    fsets: dict[Urid, Fset]


_HEADER = r"Type:\s*(\S+)\s+State:\s*(\S+)\s+MD5:\s*\(([^)]+)\)"
_LABELS = {
    "Fset Urid": "fset_urid",
    "Parent URID": "parent_urid",
    "Remote Port Count": "remote_port_count",
    "Svi Port Count": "svi_port_count",
    "Users Count": "users_count",
    "Mioitem Count": "mioitem_count",
    "VP OIF Count": "vp_oif_count",
    "FSET Gid": "fset_gid",
    "Fset MCID Gid": "fset_mcid_gid",
}
_COUNTS = {key for key in _LABELS.values() if key.endswith("_count")}
_URIDS = (
    rf"Urids\s+=>\s+Mio:(?P<mio>{CELL})\s+Parent:(?P<parent>{CELL})\s+"
    r"child_repl:(?P<child_repl>[^\s(]+)\((?P<child_repl_hash>[^)]+)\)\s+"
    rf"adj_obj:(?P<adj_obj>{CELL})",
)
_PORTS = r"\(Asic\[(\d+)\]=>\s*(l3_port_oid/port_oid(?:/nh_oid)?)\s*:\s*([^)]+)\)"


def _interface(fields: dict, key: str, value: str) -> None:
    if value.strip("-") and not is_placeholder(value):
        fields[key] = interface_name(value)


def _virtual_ports(lines: Lines, heading: str) -> dict[str, VirtualPort]:
    ports: dict[str, VirtualPort] = {}
    while row := lines.take(r"(\d+)\.\s+(.+)"):
        vp, interface, physical = interface_cells(heading, row[2], lines)
        if not re.fullmatch(rf"{INTERFACE_NAME}(?:_V|Vlan)\d+", vp):
            raise ValueError(f"Invalid virtual port: {row[0]}")
        fields: dict = {"number": int(row[1])}
        _interface(fields, "interface", interface)
        _interface(fields, "physical_interface", physical)
        if flags := lines.take(r"flags:\s*\[([^]]*)\]\s+hw_flags:\s*\[([^]]*)\]"):
            for key, value in zip(("flags", "hw_flags"), flags.groups(), strict=True):
                if not is_placeholder(value.strip()):
                    fields[key] = value.split()
        seen: set[str] = set()
        while asic := lines.take(rf"\(Asic\[(\d+)\]:\s*l2_ac_oid:\s*({CELL})\)"):
            unique_label(asic[0], seen)
            asic_ids(fields, "l2_ac_oid", asic)
        add(ports, interface_name(vp), cast(VirtualPort, fields), row[0])
    return ports


def _port_objects(row: re.Match[str]) -> PortObjects:
    labels = row[2].split("/")
    # Object IDs are separated by spaced slashes. Keep N/A in one column.
    values = [v.strip() for v in re.split(r"(?<!\S)/(?!\S)", row[3])]
    if len(labels) != len(values):
        raise ValueError(f"Invalid port objects: {row[0]}")
    return cast(
        PortObjects,
        {
            key: value
            for key, value in zip(labels, values, strict=True)
            if not is_placeholder(value)
        },
    )


def _mioitems(lines: Lines, heading: str) -> dict[str, MioItem]:
    items: dict[str, MioItem] = {}
    while row := lines.take(r"(\d+)\.\s+(.+)"):
        adj, interface, physical, kind, flags = interface_cells(heading, row[2], lines)
        if not re.fullmatch(r"0x[\da-fA-F]+", adj):
            raise ValueError(f"Invalid adjacency: {row[0]}")
        fields: dict = {"number": int(row[1])}
        _interface(fields, "interface", interface)
        _interface(fields, "physical_if", physical)
        if not is_placeholder(kind):
            fields["if_type"] = kind
        if not is_placeholder(flags):
            fields["flags"] = flags.split()
        if lines.next_line.startswith("Urids"):
            read_fields(fields, lines.rows.popleft(), _URIDS, set())
            if not fields.get("child_repl_hash", "").strip("-"):
                fields.pop("child_repl_hash", None)
        while asic := lines.take(_PORTS):
            add(fields.setdefault("asics", {}), asic[1], _port_objects(asic), asic[0])
        add(items, adj, cast(MioItem, fields), row[0])
    return items


def _members(lines: Lines) -> dict[str, dict[str, Member]]:
    members: dict[str, dict[str, Member]] = {}
    if not lines.take(r"Idx\.\s+Member Info"):
        return members
    pattern = (
        r"(\d+)\.\s+([^: ]+):\s*(\S+)"
        rf"(?:\s+\(cookie:\s*urid:([^)]+)\),\s+l3_port:\s*({CELL}))?"
    )
    while row := lines.take(pattern):
        if is_placeholder(row[3]):
            raise ValueError(f"Missing member object ID: {row[0]}")
        member = Member(index=int(row[1]))
        if row[4] and not is_placeholder(row[4]):
            member["cookie_urid"] = row[4]
        if row[5] and not is_placeholder(row[5]):
            member["l3_port"] = row[5]
        add(members.setdefault(row[2], {}), row[3], member, row[0])
    return members


def _users(lines: Lines) -> Users:
    users = Users()
    seen: set[str] = set()
    while lines.rows:
        row = lines.expect(r"urid:(\S+)\s+\(([^:]+):\s*(.+)\)")
        urid, kind, body = row.groups()
        if urid in seen:
            raise ValueError(f"Duplicate user: {row[0]}")
        seen.add(urid)
        if route := re.fullmatch(r"Mvrf:(\S+)\s+\(([^,]+),\s*(\S+)\)", body):
            vrfs = users.setdefault("routes", {}).setdefault(kind, {})
            sources = vrfs.setdefault(route[1], {}).setdefault(route[3], {})
            add(sources, route[2], urid, row[0])
        elif group := re.fullmatch(r"vlan:(\d+),\s*(\S+)", body):
            vlans = users.setdefault("groups", {}).setdefault(kind, {})
            add(vlans.setdefault(group[1], {}), group[2], urid, row[0])
        elif vlan := re.fullmatch(r"(\S+)\s+vlan:(\d+)", body):
            families = users.setdefault("vlans", {}).setdefault(kind, {})
            add(families.setdefault(vlan[1], {}), vlan[2], urid, row[0])
        else:
            raise ValueError(f"Invalid Fset user: {row[0]}")
    return users


def _svl_link(row: re.Match[str]) -> SvlLink:
    link = entry(SvlLink, "idx port gid", list(row.groups()), row[0])
    if "port" in link:
        link["port"] = interface_name(link["port"])
    return link


def _sections(lines: Lines, fields: dict) -> None:
    seen: set[str] = set()
    while lines.rows:
        if row := lines.take(r"No\.\s+(VP Interface\s+Interface\s+Physical interface)"):
            add(fields, "vp_interfaces", _virtual_ports(lines, row[1]), row[0])
        elif row := lines.take(
            r"No\.\s+(AdjID\s+Interface\s+PhysicalIf\s+IfType\s+Flags)"
        ):
            add(fields, "mioitems", _mioitems(lines, row[1]), row[0])
        elif row := lines.take(
            rf"FSET Svl Link\s*:\s*Idx:\s*({CELL})\s+Port:\s*({CELL})\s+Gid:\s*({CELL})"
        ):
            link = _svl_link(row)
            add(fields, "fset_svl_link", link, row[0])
        elif row := lines.take(rf"Asic\[(\d+)\] mcid_oid\s*:\s*({CELL})"):
            unique_label(row[0], seen)
            asic_ids(fields, "mcid_oid", row)
        elif row := lines.take(r"Hw L2 Mcg Info Asic\[(\d+)\]\s*:"):
            # Only the ASIC headings are printed for Layer 2 sets.
            asics = fields.setdefault("hw_l2_mcg_asics", [])
            if row[1] in asics:
                raise ValueError(f"Duplicate hardware section: {row[0]}")
            asics.append(row[1])
        elif row := lines.take(r"Hw IP Mcg Info Asic\[(\d+)\]\s*:"):
            add(
                fields.setdefault("hw_ip_mcg_info", {}), row[1], _members(lines), row[0]
            )
        elif row := lines.take(r"Users\s*:"):
            add(fields, "users", _users(lines), row[0])
        else:
            read_attribute(fields, lines.rows.popleft(), _LABELS, _COUNTS, seen)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) oifset urid "
    r"(?P<id>[^\s|]+)",
    doc_template="show platform software fed switch <switch> oifset urid <id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) oifset urid "
    r"(?P<id>[^\s|]+) detail",
    doc_template="show platform software fed switch <switch> oifset urid <id> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) oifset l2m",
    doc_template="show platform software fed switch <switch> oifset l2m",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) oifset l2m "
    r"hash (?P<hash>[^\s|]+)",
    doc_template="show platform software fed switch <switch> oifset l2m hash <hash>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) oifset l2m "
    r"hash (?P<hash>[^\s|]+) detail",
    doc_template=(
        "show platform software fed switch <switch> oifset l2m hash <hash> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) oifset l3m",
    doc_template="show platform software fed switch <switch> oifset l3m",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) oifset l3m "
    r"hash (?P<hash>[^\s|]+) detail",
    doc_template=(
        "show platform software fed switch <switch> oifset l3m hash <hash> detail"
    ),
)
class ShowPlatformSoftwareFedOifsetEntriesParser(
    BaseParser[
        ShowPlatformSoftwareFedOifsetEntriesResult,
        "ShowPlatformSoftwareFedOifsetEntriesResultWithNulls",
    ]
):
    """Read FED outgoing interface set entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedOifsetEntriesResult:
        """Parse outgoing interface set entries."""
        rows = cli_lines(output)
        if rows and re.fullmatch(
            r"\S+#sh pl so fed sw ac oifset urid \S+(?: detail)?", rows[0]
        ):
            rows.pop(0)
        result = ShowPlatformSoftwareFedOifsetEntriesResult(fsets={})
        for header, body in blocks(rows, _HEADER):
            fields: dict = {
                key: value
                for key, value in zip(
                    ("type", "state", "md5"), header.groups(), strict=True
                )
                if not is_placeholder(value)
            }
            _sections(Lines("\n".join(body)), fields)
            if "fset_urid" not in fields:
                raise ValueError(f"Missing Fset URID: {header[0]}")
            add(result["fsets"], fields.pop("fset_urid"), cast(Fset, fields), header[0])
        if not result["fsets"]:
            raise ValueError("Missing forwarding sets")
        return result
