"""Parse IOS-XE show cts interface output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_interface import ShowCtsInterfaceResultWithNulls

Statistic = Annotated[str, SchemaDoc("CTS interface statistic, such as authc success.")]


class VlanMapping(TypedDict):
    """VLAN security group assignment."""

    index: NotRequired[int]
    sgt: NotRequired[int]


class Interface(TypedDict):
    """CTS state, authentication, and group assignments."""

    cts: str
    mode: NotRequired[str]
    ifc_state: NotRequired[str]
    active_for: NotRequired[str]
    authentication_status: NotRequired[str]
    peer_identity: NotRequired[str]
    peer_advertised_capabilities: NotRequired[str]
    authorization_status: NotRequired[str]
    peer_sgt: NotRequired[int]
    peer_sgt_assignment: NotRequired[str]
    sap_status: NotRequired[str]
    propagate_sgt: NotRequired[str]
    cache_expiration: NotRequired[str]
    cache_applied_to_link: NotRequired[str]
    statistics: NotRequired[dict[Statistic, int]]
    l3_ipm: NotRequired[str]
    security_group: NotRequired[int]
    sgt_caching_ingress: NotRequired[str]
    sgt_caching_egress: NotRequired[str]
    vlan_sgt_map: NotRequired[dict[VlanId, VlanMapping]]


class ShowCtsInterfaceResult(TypedDict):
    """Global Dot1x feature and per-interface CTS information."""

    global_dot1x: NotRequired[str]
    interfaces: dict[InterfaceName, Interface]


def _authentication(lines: Lines, entry: Interface) -> None:
    if status := lines.value(r"Authentication Status:\s+(.+)"):
        entry["authentication_status"] = status
    if identity := lines.value(r'Peer identity:\s+"(.*)"'):
        entry["peer_identity"] = identity
    if caps := lines.value(r'Peer\'s advertised capabilities:\s+"(.*)"'):
        entry["peer_advertised_capabilities"] = caps
    if status := lines.value(r"Authorization Status:\s+(.+)"):
        entry["authorization_status"] = status
    if (tag := lines.number(r"Peer SGT:\s+(.+)")) is not None:
        entry["peer_sgt"] = tag
    if assignment := lines.value(r"Peer SGT assignment:\s+(.+)"):
        entry["peer_sgt_assignment"] = assignment
    if sap := lines.value(r"SAP Status:\s+(.+)"):
        entry["sap_status"] = sap
    if propagate := lines.value(r"Propagate SGT:\s+(.+)"):
        entry["propagate_sgt"] = propagate


def _statistics(lines: Lines, entry: Interface) -> None:
    if lines.take("Cache Info:"):
        if expiration := lines.value(r"Expiration\s*:\s*(.+)"):
            entry["cache_expiration"] = expiration
        if applied := lines.value(r"Cache applied to link\s*:\s*(.+)"):
            entry["cache_applied_to_link"] = applied
    if lines.take("Statistics:"):
        statistics = lines.counts(r"((?:authc|authz|sap|port auth) [^:]+?):\s+")
        if statistics:
            entry["statistics"] = statistics


def _vlans(lines: Lines) -> dict[str, VlanMapping]:
    mappings: dict[str, VlanMapping] = {}
    while row := lines.take(rf"Index : {NUMBER}\s+Vlan : (\d+)\s+SGT : {NUMBER}"):
        if row[2] in mappings:
            raise ValueError(f"Duplicate VLAN: {row[0]}")
        mapping = VlanMapping()
        if row[1]:
            mapping["index"] = int(row[1])
        if row[3]:
            mapping["sgt"] = int(row[3])
        mappings[row[2]] = mapping
    if not mappings:
        raise ValueError(f"Missing VLAN mappings: {lines.next_line}")
    return mappings


def _groups(lines: Lines, entry: Interface) -> None:
    if ipm := lines.take(
        rf"L3 IPM:\s+([^.]+)\.(?: Security Group = {NUMBER},\s+Name is unavailable\.)?"
    ):
        entry["l3_ipm"] = ipm[1]
        if ipm[2]:
            entry["security_group"] = int(ipm[2])
    if ingress := lines.value(r"CTS sgt-caching Ingress\s*:\s*(.+)"):
        entry["sgt_caching_ingress"] = ingress
    if egress := lines.value(r"CTS sgt-caching Egress\s*:\s*(.+)"):
        entry["sgt_caching_egress"] = egress
    if lines.take("Vlan sgt-map"):
        entry["vlan_sgt_map"] = _vlans(lines)


def _interface(lines: Lines) -> Interface:
    cts = lines.expect(r"CTS is ([^,]+?)(?:, mode:\s+(.+)|\.)")
    entry = Interface(cts=cts[1])
    if cts[2] and has_value(cts[2]):
        entry["mode"] = cts[2]
    if state := lines.value(r"IFC state:\s+(.+)"):
        entry["ifc_state"] = state
    if active := lines.value(r"Interface Active for\s+(.+)"):
        entry["active_for"] = active
    _authentication(lines, entry)
    _statistics(lines, entry)
    _groups(lines, entry)
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"show cts interface (?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show cts interface <interface>",
)
@register(OS.CISCO_IOSXE, "show cts interface")
class ShowCtsInterfaceParser(
    BaseParser[ShowCtsInterfaceResult, "ShowCtsInterfaceResultWithNulls"]
):
    """Parse show cts interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCtsInterfaceResult:
        """Read interfaces with or without a global feature line."""
        lines = Lines.cts(output, rf"show cts interface(?: {INTERFACE_ARGUMENT})?")
        result = ShowCtsInterfaceResult(interfaces={})
        if dot1x := lines.value(r"Global Dot1x feature is (.+)"):
            result["global_dot1x"] = dot1x
        while header := lines.take(rf"Interface ({INTERFACE_NAME}):"):
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            if name in result["interfaces"]:
                raise ValueError(f"Duplicate interface: {header[0]}")
            result["interfaces"][name] = _interface(lines)
        lines.finish()
        if not result["interfaces"]:
            raise ValueError("Missing CTS interfaces")
        return result
