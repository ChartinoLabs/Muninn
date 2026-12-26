"""Parse IOS-XE LISP dynamic-eid output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, blocks, is_placeholder
from muninn.parsers.iosxe._lisp_instances import (
    ADDRESS,
    EID_TABLE,
    INSTANCE,
    LOCATOR,
    ROUTER_INSTANCE,
    VLAN,
    DynamicName,
    Eid,
    InstanceId,
    RouterId,
    dynamic_tables,
    read_values,
)
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_dynamic_eid import (
        ShowLispDynamicEidResultWithNulls,
    )


class Discovery(TypedDict):
    """One discovered address and its activity."""

    interface: NotRequired[str]
    uptime: NotRequired[str]
    last_activity: NotRequired[str]
    discovered_by: NotRequired[str]
    flags: NotRequired[list[str]]


class DynamicEid(TypedDict):
    """Database mapping, registration settings, and roaming EIDs."""

    database_mapping_eid_prefix: NotRequired[str]
    locator_set: NotRequired[str]
    registering_more_specific_dynamic_eids: NotRequired[bool]
    map_servers: NotRequired[list[str]]
    use_global_map_server: NotRequired[bool]
    site_based_multicast_map_notify_group: NotRequired[str]
    roaming_dynamic_eids_discovered: NotRequired[int]
    last_dynamic_eid_discovered: NotRequired[str]
    discovered_ago: NotRequired[str]
    discoveries: NotRequired[dict[Eid, Discovery]]


class DynamicInstance(TypedDict):
    """Named mappings in a VRF or a layer 2 instance."""

    vrfs: NotRequired[dict[VrfName, dict[DynamicName, DynamicEid]]]
    dynamic_eids: NotRequired[dict[DynamicName, DynamicEid]]


class ShowLispDynamicEidResult(TypedDict):
    """Dynamic EIDs by LISP router and instance ID."""

    routers: dict[RouterId, dict[InstanceId, DynamicInstance]]


_MAPPING = (
    rf"Database-mapping EID-prefix: (?P<database_mapping_eid_prefix>{CELL}), "
    r"locator-set (?P<locator_set>.+)",
    r"Site-based multicast Map-Notify group: "
    r"(?P<site_based_multicast_map_notify_group>.+)",
    r"Number of roaming dynamic-EIDs discovered: "
    r"(?P<roaming_dynamic_eids_discovered>.+)",
    rf"Last dynamic-EID discovered: (?P<last_dynamic_eid_discovered>{CELL}), "
    r"(?P<discovered_ago>.+) ago",
)
_DISCOVERY = re.compile(rf"({ADDRESS}),\s*([^,]*), uptime: (.+)")
_ACTIVITY = re.compile(r"last activity: (.+?), discovered by: ([^,]+)(?:, (.+))?")


def _discovery(match: re.Match[str]) -> Discovery:
    entry = Discovery()
    if not is_placeholder(match[2]):
        entry["interface"] = canonical_interface_name(match[2], os=OS.CISCO_IOSXE)
    if not is_placeholder(match[3]):
        entry["uptime"] = match[3]
    return entry


def _activity(entry: Discovery, match: re.Match[str]) -> None:
    if not is_placeholder(match[1]):
        entry["last_activity"] = match[1]
    if not is_placeholder(match[2]):
        entry["discovered_by"] = match[2]
    if match[3] and (
        flags := [v for v in match[3].split(", ") if not is_placeholder(v)]
    ):
        entry["flags"] = flags


def _setting(fields: dict[str, object], servers: list[str], line: str) -> None:
    if line == "Registering more-specific dynamic-EIDs":
        add(fields, "registering_more_specific_dynamic_eids", True, line)
    elif line == "Map-Server(s): none configured, use global Map-Server":
        add(fields, "map_servers", [], line)
        add(fields, "use_global_map_server", True, line)
    elif match := re.fullmatch(rf"Map-Server\(s\): ({CELL})", line):
        if not is_placeholder(match[1]):
            if match[1] in servers:
                raise ValueError(f"Duplicate map server: {line}")
            servers.append(match[1])
    else:
        read_values(fields, line, _MAPPING, {"roaming_dynamic_eids_discovered"})


def _mapping(lines: list[str]) -> DynamicEid:
    fields: dict[str, object] = {}
    servers: list[str] = []
    discoveries: dict[str, Discovery] = {}
    current = None
    for line in lines:
        if match := _DISCOVERY.fullmatch(line):
            current = _discovery(match)
            add(discoveries, match[1], current, line)
        elif current is not None and (match := _ACTIVITY.fullmatch(line)):
            _activity(current, match)
            current = None
        else:
            _setting(fields, servers, line)
    if servers:
        add(fields, "map_servers", servers, str(servers))
    if discoveries:
        fields["discoveries"] = discoveries
    return cast(DynamicEid, fields)


@register(
    OS.CISCO_IOSXE,
    rf"show lisp {ROUTER_INSTANCE} dynamic-eid(?: detail)?",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> dynamic-eid [detail]",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {LOCATOR} {INSTANCE} dynamic-eid(?: detail)?",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id"
        " <instance-id> dynamic-eid [detail]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {EID_TABLE} dynamic-eid(?: detail)?",
    doc_template="show lisp eid-table [vrf] <eid-table> dynamic-eid [detail]",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {VLAN} dynamic-eid(?: detail)?",
    doc_template="show lisp eid-table vlan <vlan> dynamic-eid [detail]",
)
class ShowLispDynamicEidParser(
    BaseParser[ShowLispDynamicEidResult, "ShowLispDynamicEidResultWithNulls"]
):
    """Parse LISP dynamic-eid reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispDynamicEidResult:
        """Read both the mapping report and its optional detail rows."""
        result = ShowLispDynamicEidResult(routers={})
        for router, iid, vrf, lines in dynamic_tables(output, "Information"):
            mappings: dict[str, DynamicEid] = {}
            for header, body in blocks(lines, r"Dynamic-EID name: (.+)"):
                add(mappings, header[1], _mapping(body), header[0])
            if not mappings:
                raise ValueError(f"Missing dynamic EIDs for IID {iid}")
            instance = result["routers"].setdefault(router, {}).setdefault(iid, {})
            if vrf:
                add(
                    instance.setdefault("vrfs", {}),
                    vrf,
                    mappings,
                    f"IID {iid}, VRF {vrf}",
                )
            elif "dynamic_eids" in instance:
                raise ValueError(f"Duplicate dynamic EIDs for IID {iid}")
            else:
                instance["dynamic_eids"] = mappings
        return result
