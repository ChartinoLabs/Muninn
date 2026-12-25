"""Parse IOS-XE show ethernet service instance detail."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._l2vpn import insert, interface
from ._mpls import NUMBER, MplsLines, has_value
from ._service_instance import InstanceId, Statistics, service_lines, statistics

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ethernet_service_instance_detail import (
        ShowEthernetServiceInstanceDetailResultWithNulls,
    )


MicroblockType = Annotated[str, SchemaDoc("EFP microblock type.")]
TrafficType = Annotated[str, SchemaDoc("Storm control traffic type.")]


class Microblock(TypedDict):
    """EFP microblock parameters."""

    bridge_domain: NotRequired[str]
    l2_multicast_gid: NotRequired[int]
    enable: NotRequired[int]
    format_type: NotRequired[int]
    circuit_id: NotRequired[str]
    remote_id: NotRequired[str]
    storm_control_cir: NotRequired[dict[TrafficType, int]]


class Instance(TypedDict):
    """Service attributes, EFP statistics, and microblocks."""

    type: NotRequired[str]
    description: NotRequired[str]
    initiators: NotRequired[str]
    control_policy: NotRequired[str]
    associated_evc: NotRequired[str]
    l2protocol: NotRequired[str]
    ce_vlans: NotRequired[str]
    encapsulation: NotRequired[str]
    rewrite: NotRequired[str]
    interface_dot1q_tunnel_ethertype: NotRequired[str]
    state: NotRequired[str]
    l2_acl_inbound: NotRequired[str]
    l2_acl_permit_count: NotRequired[int]
    l2_acl_deny_count: NotRequired[int]
    efp_statistics: NotRequired[Statistics]
    microblocks: NotRequired[dict[MicroblockType, Microblock]]


class ShowEthernetServiceInstanceDetailResult(TypedDict):
    """Instances by interface and ID, or standalone EFP microblocks."""

    interfaces: NotRequired[dict[InterfaceName, dict[InstanceId, Instance]]]
    microblocks: NotRequired[dict[MicroblockType, Microblock]]


_ATTRIBUTES = {
    "Service Instance Type": "type",
    "Service instance type": "type",
    "Description": "description",
    "Intiators": "initiators",
    "Control policy": "control_policy",
    "Associated EVC": "associated_evc",
    "CE-Vlans": "ce_vlans",
    "CEVlans": "ce_vlans",
    "Encapsulation": "encapsulation",
    "Rewrite": "rewrite",
    "Interface Dot1q Tunnel Ethertype": "interface_dot1q_tunnel_ethertype",
    "State": "state",
    "L2 ACL (inbound)": "l2_acl_inbound",
    "L2 ACL permit count": "l2_acl_permit_count",
    "L2 ACL deny count": "l2_acl_deny_count",
}
_PARAMETERS = {
    "Bridge-domain": "bridge_domain",
    "L2 Multicast GID": "l2_multicast_gid",
    "Enable": "enable",
    "Format Type": "format_type",
    "cricuit id": "circuit_id",
    "remote id": "remote_id",
}
_NUMERIC = {
    "enable",
    "format_type",
    "l2_multicast_gid",
    "l2_acl_permit_count",
    "l2_acl_deny_count",
}


def _field(entry: dict, fields: dict[str, str], line: str) -> None:
    label, sep, text = line.partition(":")
    if not sep or label not in fields:
        raise ValueError(f"Unexpected service instance field: {line}")
    field = fields[label]
    value = text.strip()
    if not has_value(value):
        return
    if field in _NUMERIC and not value.isdecimal():
        raise ValueError(f"Invalid service instance number: {line}")
    insert(entry, field, int(value) if field in _NUMERIC else value, line)


def _microblock(lines: MplsLines) -> Microblock:
    block: dict = {}
    lines.accept("PPPoE IA info")
    while lines.line and not lines.line.startswith(
        ("Microblock type:", "Service Instance ID:")
    ):
        if storm := lines.accept(rf"storm-control (\S+) cir {NUMBER}"):
            if storm[2]:
                insert(
                    block.setdefault("storm_control_cir", {}),
                    storm[1],
                    int(storm[2]),
                    storm[0],
                )
        else:
            _field(block, _PARAMETERS, lines.take(r".+")[0])
    return cast(Microblock, block)


def _blocks(lines: MplsLines) -> dict[str, Microblock]:
    blocks: dict[str, Microblock] = {}
    while row := lines.accept(r"Microblock type: (.+)"):
        insert(blocks, row[1], _microblock(lines), row[0])
    if not blocks:
        raise ValueError(f"Expected an EFP microblock: {lines.line}")
    return blocks


def _instance(lines: MplsLines, heading: str) -> tuple[str, Instance]:
    entry: dict = {}
    while lines.line and not lines.line.startswith("Service Instance ID:"):
        if port := lines.accept(rf"Associated Interface: ({INTERFACE_NAME})"):
            insert(entry, "interface", interface(port[1]), port[0])
        elif protocol := lines.accept(r"L2protocol (.+)"):
            if has_value(protocol[1]):
                insert(entry, "l2protocol", protocol[1], protocol[0])
        elif lines.accept("EFP Statistics:"):
            insert(entry, "efp_statistics", statistics(lines), "EFP Statistics:")
        elif lines.accept("EFP Microblocks:"):
            lines.take(r"\*+")
            insert(entry, "microblocks", _blocks(lines), "EFP Microblocks:")
        else:
            _field(entry, _ATTRIBUTES, lines.take(r".+")[0])
    if "interface" not in entry:
        raise ValueError(f"Missing associated interface for {heading}")
    return entry.pop("interface"), cast(Instance, entry)


@register(
    OS.CISCO_IOSXE,
    r"show ethernet service instance interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) detail",
    doc_template="show ethernet service instance interface <interface> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show ethernet service instance id (?P<instance_id>\d+) "
    rf"interface (?P<interface>{INTERFACE_ARGUMENT}) detail",
    doc_template="show ethernet service instance id <instance-id> "
    "interface <interface> detail",
)
@register(OS.CISCO_IOSXE, "show ethernet service instance detail")
class ShowEthernetServiceInstanceDetailParser(
    BaseParser[
        ShowEthernetServiceInstanceDetailResult,
        "ShowEthernetServiceInstanceDetailResultWithNulls",
    ]
):
    """Parse show ethernet service instance detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowEthernetServiceInstanceDetailResult:
        """Read show ethernet service instance detail output."""
        lines = service_lines(output)
        result = ShowEthernetServiceInstanceDetailResult()
        if lines.line.startswith("Microblock type:"):
            result["microblocks"] = _blocks(lines)
            lines.finish()
            return result
        while lines.line:
            row = lines.take(r"Service Instance ID: (\d+)")
            name, entry = _instance(lines, row[0])
            instances = result.setdefault("interfaces", {}).setdefault(name, {})
            insert(instances, row[1], entry, row[0])
        if not result:
            raise ValueError("No service instance details")
        return result
