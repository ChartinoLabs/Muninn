"""Parse 'show ip igmp local-groups' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import (
    insert,
    interface,
    present,
    table_rows,
    vrf_blocks,
)
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, InterfaceName, SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_igmp_local_groups import (
        ShowIpIgmpLocalGroupsResultWithNulls,
    )


class LocalMembership(TypedDict):
    """Local membership type and time since the last report."""

    type: NotRequired[str]
    last_reported: NotRequired[str]


class LocalVrf(TypedDict):
    """Local groups by group address, source, and interface."""

    groups: dict[
        GroupAddress, dict[SourceAddress, dict[InterfaceName, LocalMembership]]
    ]


class ShowIpIgmpLocalGroupsResult(TypedDict):
    """Locally joined IGMP groups by VRF."""

    vrfs: dict[VrfName, LocalVrf]


_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+(\*|{IPV4_ADDRESS})\s+(\S+)\s+({INTERFACE_NAME})(?:\s+(\S+))?"
)


@register(
    OS.CISCO_NXOS,
    r"show ip igmp local-groups vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip igmp local-groups vrf <vrf>",
)
class ShowIpIgmpLocalGroupsParser(
    BaseParser[ShowIpIgmpLocalGroupsResult, "ShowIpIgmpLocalGroupsResultWithNulls"]
):
    """Parse 'show ip igmp local-groups' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpLocalGroupsResult:
        """Parse 'show ip igmp local-groups' output."""
        vrfs: dict[str, LocalVrf] = {}
        for name, rows in vrf_blocks(output, "IGMP Locally Joined Group Membership"):
            vrf: LocalVrf = {"groups": {}}
            insert(vrfs, name, vrf, name)
            columns = (
                "Group Address",
                "Source Address",
                "Type",
                "Interface",
                "Last Reported",
            )
            for row in table_rows(rows, columns):
                match = _ROW.fullmatch(row)
                if not match:
                    raise ValueError(f"Invalid local membership: {row}")
                entries = (
                    vrf["groups"].setdefault(match[1], {}).setdefault(match[2], {})
                )
                entry: LocalMembership = {}
                if present(match[3]):
                    entry["type"] = match[3]
                if present(match[5]):
                    entry["last_reported"] = match[5]
                insert(entries, interface(match[4]), entry, row)
        if not any(v["groups"] for v in vrfs.values()):
            raise ValueError("No local memberships")
        return {"vrfs": vrfs}
