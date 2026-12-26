"""Parse IOS-XE LISP forwarding state output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, VrfName
from muninn.tags import ParserTag

from ._fields import add
from ._lisp_reports import SERVICE
from ._lisp_tables import InstanceId, RouterId, lisp_lines
from ._routing import interface
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_forwarding_state import (
        ShowLispForwardingStateResultWithNulls,
    )


class Family(TypedDict):
    """Forwarding settings for an EID address family."""

    configured_roles: NotRequired[list[str]]
    eid_table: str
    alt_table: NotRequired[str]
    locator_status_bits: NotRequired[str]
    nonce: NotRequired[str]
    ttl_propagation: NotRequired[str]
    table_suppression: NotRequired[str]
    sgt_policy_fwd: NotRequired[str]


class LayerTwo(TypedDict):
    """Layer 2 forwarding settings."""

    configured_role: NotRequired[str]
    domain_id: NotRequired[int]
    ipv4_unnumbered_interface: NotRequired[str]
    ipv6_unnumbered_interface: NotRequired[str]


class Transport(TypedDict):
    """RLOC forwarding settings for one address family."""

    rloc_table: str
    path_mtu_discovery_min: NotRequired[int]
    path_mtu_discovery_max: NotRequired[int]
    rloc_filter_handle: NotRequired[str]


class TransportVrf(TypedDict):
    """RLOC transport VRF and family tables."""

    vrf_id: str
    address_families: dict[AddressFamily, Transport]


class Forwarding(TypedDict):
    """Forwarding state within an EID VRF."""

    eid_table: str
    vrf_id: str
    address_families: dict[AddressFamily, Family]
    l2: NotRequired[LayerTwo]
    rloc_transport_vrfs: NotRequired[dict[VrfName, TransportVrf]]
    lisp_virtual_interface: NotRequired[str]
    user: NotRequired[str]


class ShowLispForwardingStateResult(TypedDict):
    """EID table and forwarding state by router, instance, and VRF."""

    routers: dict[RouterId, dict[InstanceId, dict[VrfName, Forwarding]]]


def _family(lines: Lines) -> Family:
    roles = lines.value(r"Configured roles\s+(.+)")
    table = lines.expect(r"EID table\s+(\S+)")[1]
    alt = lines.value(r"ALT table\s+(\S+)")
    entry: Family = {"eid_table": table}
    if roles:
        entry["configured_roles"] = roles.split("|")
    if bits := lines.value(r"Locator status bits\s+(.+)"):
        entry["locator_status_bits"] = bits
    nonce = lines.value(r"Nonce\s+(.+)")
    if ttl := lines.value(r"TTL Propagation\s+(.+)"):
        entry["ttl_propagation"] = ttl
    if suppress := lines.value(r"Table Suppression\s+(.+)"):
        entry["table_suppression"] = suppress
    if policy := lines.value(r"SGT Policy Fwd\s+(.+)"):
        entry["sgt_policy_fwd"] = policy
    if alt and alt != "<null>":
        entry["alt_table"] = alt
    if nonce:
        entry["nonce"] = nonce
    return entry


def _layer_two(lines: Lines) -> LayerTwo:
    entry: LayerTwo = {}
    if role := lines.value(r"Configured role\s+(.+)"):
        entry["configured_role"] = role
    if (domain := lines.number(r"L2 Domain ID\s+(.+)")) is not None:
        entry["domain_id"] = domain
    if ipv4 := lines.value(r"IPv4 Unnum I/F\s+(.+)"):
        entry["ipv4_unnumbered_interface"] = interface(ipv4)
    if ipv6 := lines.value(r"IPv6 Unnum I/F\s+(.+)"):
        entry["ipv6_unnumbered_interface"] = interface(ipv6)
    return entry


def _transport(lines: Lines, vrf_id: str) -> TransportVrf:
    entries: dict[str, Transport] = {}
    while row := lines.take(r"(\S+) RLOC table\s+(\S+)"):
        add(entries, row[1], Transport(rloc_table=row[2]), row[0])
    for family, entry in entries.items():
        if mtu := lines.take(
            rf"{re.escape(family)} path MTU discovery\s+min\s+{NUMBER} max\s+{NUMBER}"
        ):
            if mtu[1]:
                entry["path_mtu_discovery_min"] = int(mtu[1])
            if mtu[2]:
                entry["path_mtu_discovery_max"] = int(mtu[2])
    for family, entry in entries.items():
        if handle := lines.value(rf"{re.escape(family)} RLOC fltr handle\s+(\S+)"):
            entry["rloc_filter_handle"] = handle
    return {"vrf_id": vrf_id, "address_families": entries}


def _state(lines: Lines, table: str, vrf_id: str) -> tuple[str, Forwarding]:
    state: Forwarding = {"eid_table": table, "vrf_id": vrf_id, "address_families": {}}
    while row := lines.take(r"(IPv\d+)"):
        add(state["address_families"], row[1], _family(lines), row[0])
    if lines.take("L2"):
        state["l2"] = _layer_two(lines)
    while vrf := lines.take(r"RLOC transport VRF\s+(\S+) \((\S+)\)"):
        add(
            state.setdefault("rloc_transport_vrfs", {}),
            vrf[1],
            _transport(lines, vrf[2]),
            vrf[0],
        )
    router = lines.expect(r"LISP router ID\s+(\d+)")[1]
    if name := lines.value(r"LISP virtual interface\s+(\S+)"):
        state["lisp_virtual_interface"] = interface(name)
    if user := lines.value(r"User\s+(.+)"):
        state["user"] = user
    return router, state


@register(
    OS.CISCO_IOSXE,
    r"show ip lisp instance-id (?P<instance_id>\d+|\*) forwarding state",
    doc_template="show ip lisp instance-id <instance-id> forwarding state",
)
@register(
    OS.CISCO_IOSXE,
    r"show ipv6 lisp instance-id (?P<instance_id>\d+|\*) forwarding state",
    doc_template="show ipv6 lisp instance-id <instance-id> forwarding state",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp instance-id (?P<instance_id>\d+|\*) "
    rf"{SERVICE} forwarding state",
    doc_template="show lisp instance-id <instance-id> <service> forwarding state",
)
class ShowLispForwardingStateParser(
    BaseParser[ShowLispForwardingStateResult, "ShowLispForwardingStateResultWithNulls"]
):
    """Parse LISP forwarding state reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispForwardingStateResult:
        """Read the reported LISP forwarding state."""
        lines = lisp_lines(output)
        result: ShowLispForwardingStateResult = {"routers": {}}
        while lines.rows:
            table = lines.expect(r"LISP forwarding state for EID table (\S+)")[1]
            iid = lines.expect(r"Instance ID\s+(\d+)")[1]
            vrf = lines.expect(r"EID VRF\s+(\S+) \((\S+)\)")
            router, state = _state(lines, table, vrf[2])
            vrfs = result["routers"].setdefault(router, {}).setdefault(iid, {})
            add(vrfs, vrf[1], state, vrf[0])
        return result
