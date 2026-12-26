"""Parse IOS-XE LISP dynamic EID detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._cli import PLACEHOLDER
from ._fields import add, is_placeholder
from ._lisp_reports import ADDRESS, IID, INSTANCE, NAME, VLAN, dynamic_tables
from ._lisp_tables import DynamicName, InstanceId, MapServer, RouterId, reports
from ._routing import interface
from ._security import IP_ADDRESS, NUMBER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_dynamic_eid_detail import (
        ShowLispDynamicEidDetailResultWithNulls,
    )


Address = Annotated[str, SchemaDoc("Roaming EID address.")]


class Discovery(TypedDict):
    """Interface and discovery details of a roaming EID."""

    interface: NotRequired[str]
    uptime: NotRequired[str]
    last_activity: NotRequired[str]
    discovered_by: NotRequired[str]
    flags: NotRequired[list[str]]


class Server(TypedDict):
    """Map-server attributes."""

    mode: NotRequired[str]


class Registration(TypedDict):
    """Registration settings for dynamic EIDs."""

    registering_more_specific: NotRequired[bool]
    map_servers: NotRequired[dict[MapServer, Server]]
    use_global_map_server: NotRequired[bool]
    site_based_multicast_map_notify_group: NotRequired[str]


class DynamicEid(Registration):
    """Database mapping and roaming EIDs."""

    eid_prefix: str
    locator_set: str
    roaming_dynamic_eids_discovered: NotRequired[int]
    last_dynamic_eid: NotRequired[str]
    last_discovered_ago: NotRequired[str]
    roaming_dynamic_eids: dict[Address, Discovery]


class DynamicInstance(TypedDict):
    """Named mappings in a VRF or a layer 2 instance."""

    vrfs: NotRequired[dict[VrfName, dict[DynamicName, DynamicEid]]]
    dynamic_eids: NotRequired[dict[DynamicName, DynamicEid]]


class ShowLispDynamicEidDetailResult(TypedDict, total=False):
    """Dynamic EIDs by router, VRF, and name."""

    routers: dict[RouterId, dict[VrfName, dict[DynamicName, DynamicEid]]]
    router_instances: dict[RouterId, dict[InstanceId, DynamicInstance]]


def _servers(lines: Lines, entry: Registration) -> None:
    if lines.take(r"Map-Server\(s\): none configured, use global Map-Server"):
        entry["map_servers"] = {}
        entry["use_global_map_server"] = True
    while row := lines.take(
        rf"Map-Server\(s\): ({IP_ADDRESS}|{PLACEHOLDER})(?:\s+\((.+)\))?"
    ):
        if is_placeholder(row[1]):
            continue
        server: Server = {}
        if row[2]:
            server["mode"] = row[2]
        add(entry.setdefault("map_servers", {}), row[1], server, row[0])
    if group := lines.value(r"Site-based multicast Map-Notify group: (.+)"):
        if group != "none configured":
            entry["site_based_multicast_map_notify_group"] = group


def _mapping(lines: Lines) -> DynamicEid:
    mapping = lines.expect(r"Database-mapping EID-prefix: (\S+), locator-set (\S+)")
    register = lines.take("Registering more-specific dynamic-EIDs")
    options: Registration = {}
    if register:
        options["registering_more_specific"] = True
    _servers(lines, options)
    count = lines.take(rf"Number of roaming dynamic-EIDs discovered: {NUMBER}")
    settings: DynamicEid = {
        **options,
        "eid_prefix": mapping[1],
        "locator_set": mapping[2],
        "roaming_dynamic_eids": {},
    }
    if count and count[1]:
        settings["roaming_dynamic_eids_discovered"] = int(count[1])
    if last := lines.take(r"Last dynamic-EID discovered: (\S+), (\S+) ago"):
        if has_value(last[1]):
            settings["last_dynamic_eid"] = last[1]
        if has_value(last[2]):
            settings["last_discovered_ago"] = last[2]
    while row := lines.take(rf"({ADDRESS}),\s*([^,]*), uptime: (.+)"):
        add(settings["roaming_dynamic_eids"], row[1], _discovery(lines, row), row[0])
    return settings


def _discovery(lines: Lines, row: re.Match[str]) -> Discovery:
    item: Discovery = {}
    if row[2] and has_value(row[2]):
        item["interface"] = interface(row[2])
    if has_value(row[3]):
        item["uptime"] = row[3]
    if activity := lines.take(
        r"last activity: (.+?), discovered by: ([^,]+)(?:, (.+))?"
    ):
        if has_value(activity[1]):
            item["last_activity"] = activity[1]
        if has_value(activity[2]):
            item["discovered_by"] = activity[2]
        if activity[3] and (
            flags := [v for v in activity[3].split(", ") if has_value(v)]
        ):
            item["flags"] = flags
    return item


def _entries(lines: Lines) -> dict[str, DynamicEid]:
    entries: dict[str, DynamicEid] = {}
    while name := lines.take(r"Dynamic-EID name: (.+)"):
        add(entries, name[1], _mapping(lines), name[0])
    return entries


def _instances(output: str) -> dict[str, dict[str, DynamicInstance]]:
    routers: dict[str, dict[str, DynamicInstance]] = {}
    for router, iid, vrf, rows in dynamic_tables(output, "Information"):
        lines = Lines.from_rows(rows)
        mappings = _entries(lines)
        lines.finish()
        if not mappings:
            raise ValueError(f"Missing dynamic EIDs for IID {iid}")
        instance = routers.setdefault(router, {}).setdefault(iid, {})
        if vrf:
            add(instance.setdefault("vrfs", {}), vrf, mappings, f"IID {iid}, VRF {vrf}")
        elif "dynamic_eids" in instance:
            raise ValueError(f"Duplicate dynamic EIDs for IID {iid}")
        else:
            instance["dynamic_eids"] = mappings
    return routers


@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} dynamic-eid(?: detail)?",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> dynamic-eid [detail]",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table (?P<locator_table>{NAME}) {IID} dynamic-eid(?: detail)?",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id"
        " <instance-id> dynamic-eid [detail]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp eid-table (?:vrf )?(?P<eid_table>{NAME}) dynamic-eid(?: detail)?",
    doc_template="show lisp eid-table [vrf] <eid-table> dynamic-eid [detail]",
)
@register(
    OS.CISCO_IOSXE,
    rf"{VLAN} dynamic-eid(?: detail)?",
    doc_template="show lisp eid-table vlan <vlan> dynamic-eid [detail]",
)
class ShowLispDynamicEidDetailParser(
    BaseParser[
        ShowLispDynamicEidDetailResult, "ShowLispDynamicEidDetailResultWithNulls"
    ]
):
    """Parse LISP dynamic EID detail reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispDynamicEidDetailResult:
        """Read the reported LISP dynamic EID detail."""
        if "LISP Dynamic EID Information for VRF" not in output:
            return {"router_instances": _instances(output)}
        routers: dict[str, dict[str, dict[str, DynamicEid]]] = {}
        for router, iid, lines in reports(output):
            if iid:
                raise ValueError(f"Unexpected instance banner: {iid}")
            while lines.rows:
                lines.expect("-+")
                vrf = lines.expect(r'LISP Dynamic EID Information for VRF "(.+)"')
                add(routers.setdefault(router, {}), vrf[1], _entries(lines), vrf[0])
        return {"routers": routers}
