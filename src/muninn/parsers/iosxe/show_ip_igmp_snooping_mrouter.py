"""Parse IOS-XE IGMP and MLD snooping multicast router ports."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._igmp_snooping import port_name, unset
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_snooping_mrouter import (
        ShowIpIgmpSnoopingMrouterResultWithNulls,
    )

RouterPort = Annotated[
    str, SchemaDoc("Multicast router interface or local Router port.")
]


class Port(TypedDict):
    """Port with its parenthesized learning type, when printed."""

    type: NotRequired[str]


class ShowIpIgmpSnoopingMrouterResult(TypedDict):
    """Multicast router ports by VLAN."""

    vlans: dict[VlanId, dict[RouterPort, Port]]


def _add_ports(ports: dict[str, Port], column: str, line: str) -> None:
    for token in column.split(","):
        match = re.fullmatch(r"([^\s()]+)(?:\(([^()]*)\))?", token.strip())
        if not match:
            raise ValueError(f"Invalid multicast router port: {line}")
        try:
            name = port_name(match[1])
        except ValueError as exc:
            raise ValueError(f"Invalid multicast router port: {line}") from exc
        if name in ports:
            raise ValueError(f"Duplicate multicast router port: {line}")
        entry = Port()
        if match[2] and not unset(match[2].strip()):
            entry["type"] = match[2].strip()
        ports[name] = entry


_MLD = r"show ipv6 mld snooping mrouter vlan (?P<vlan_id>\d+)"


@register(
    OS.CISCO_IOSXE,
    _MLD,
    doc_template="show ipv6 mld snooping mrouter vlan <vlan-id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip igmp snooping mrouter vlan (?P<vlan>\d+)",
    doc_template="show ip igmp snooping mrouter vlan <vlan>",
)
@register(OS.CISCO_IOSXE, "show ip igmp snooping mrouter")
class ShowIpIgmpSnoopingMrouterParser(
    BaseParser[
        ShowIpIgmpSnoopingMrouterResult, "ShowIpIgmpSnoopingMrouterResultWithNulls"
    ]
):
    """Parse multicast router port lists."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSnoopingMrouterResult:
        """Group ports under their VLAN, retaining local router entries."""
        vlans: dict[str, dict[str, Port]] = {}
        body = re.sub(
            r",[ \t]*\n[ \t]+",
            ", ",
            command_body(
                output, rf"show ip igmp snooping mrouter(?: vlan \d+)?|{_MLD}"
            ),
        )
        for raw in body.splitlines():
            line = raw.strip()
            if not line or SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if line.split() == ["Vlan", "ports"]:
                continue
            match = re.fullmatch(r"(\d+)(?:\s+(.+))?", line)
            if not match:
                raise ValueError(f"Invalid multicast router row: {line}")
            vlan, column = match.groups("")
            if vlan in vlans and (not vlans[vlan] or unset(column)):
                raise ValueError(f"Duplicate multicast router VLAN: {line}")
            ports = vlans.setdefault(vlan, {})
            if not unset(column):
                _add_ports(ports, column, line)
        if not vlans:
            raise ValueError("No multicast router ports found")
        return {"vlans": vlans}
