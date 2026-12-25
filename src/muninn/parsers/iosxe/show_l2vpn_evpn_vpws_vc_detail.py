"""Parse IOS-XE 'show l2vpn evpn vpws vc detail' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, interface, lines, present
from muninn.parsers.iosxe._mpls import NUMBER, PLACEHOLDER, MplsLines
from muninn.parsers.iosxe.show_mpls_l2transport_vc_detail import (
    Dataplane,
    _dataplane,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_vpws_vc_detail import (
        ShowL2vpnEvpnVpwsVcDetailResultWithNulls,
    )


class Counters(TypedDict):
    """Transit packet and byte counts and drops for one direction."""

    transit_packets: NotRequired[int]
    bytes: NotRequired[int]
    drops: NotRequired[int]


class Transition(TypedDict):
    """A VC state change in the order shown."""

    event: str
    from_state: str
    to_state: str
    timestamp: str
    age: str


class VirtualCircuit(TypedDict):
    """VPWS service, forwarding, counters, and state history."""

    name: NotRequired[str]
    state: NotRequired[str]
    type: NotRequired[str]
    source: NotRequired[int]
    target: NotRequired[int]
    local_label: NotRequired[int]
    remote_label: NotRequired[int]
    next_hop: NotRequired[str]
    member_interface: NotRequired[str]
    member_interface_state: NotRequired[str]
    status_interface: NotRequired[str]
    interface_status: NotRequired[str]
    output_interface: NotRequired[str]
    imposed_label_stack: NotRequired[list[int]]
    preferred_path_state: NotRequired[str]
    default_path: NotRequired[str]
    dataplane: NotRequired[Dataplane]
    rx_counters: NotRequired[Counters]
    tx_counters: NotRequired[Counters]
    state_transitions: NotRequired[int]
    transitions_shown: NotRequired[int]
    history: NotRequired[list[Transition]]


class ShowL2vpnEvpnVpwsVcDetailResult(TypedDict):
    """VPWS virtual circuits by EVPN ID."""

    virtual_circuits: dict[Evi, VirtualCircuit]


def _service(rows: MplsLines, entry: VirtualCircuit) -> None:
    if ids := rows.accept(
        rf"VPWS Service Instance ID: Source {NUMBER}, Target {NUMBER}"
    ):
        if ids[1]:
            entry["source"] = int(ids[1])
        if ids[2]:
            entry["target"] = int(ids[2])
    if labels := rows.accept(rf"Labels: Local {NUMBER}, Remote {NUMBER}"):
        if labels[1]:
            entry["local_label"] = int(labels[1])
        if labels[2]:
            entry["remote_label"] = int(labels[2])
    if (hop := rows.accept(r"Next Hop Address: (\S+)")) and present(hop[1]):
        entry["next_hop"] = hop[1]


def _member(rows: MplsLines, entry: VirtualCircuit) -> None:
    if member := rows.accept(
        rf"Associated member interface ({INTERFACE_NAME}|{PLACEHOLDER}) (.+), "
        rf"({INTERFACE_NAME}|{PLACEHOLDER}) status is (.+)"
    ):
        if present(member[1]):
            entry["member_interface"] = interface(member[1])
        if present(member[3]):
            entry["status_interface"] = interface(member[3])
        if present(member[2]):
            entry["member_interface_state"] = member[2]
        if present(member[4]):
            entry["interface_status"] = member[4]


def _forwarding(rows: MplsLines, entry: VirtualCircuit) -> None:
    _member(rows, entry)
    if port := rows.accept(
        rf"Output interface: ({INTERFACE_NAME}|{PLACEHOLDER}), "
        rf"imposed label stack \{{(\d+(?:\s+\d+)*|{PLACEHOLDER})?\}}"
    ):
        if present(port[1]):
            entry["output_interface"] = interface(port[1])
        if not port[2] or present(port[2]):
            entry["imposed_label_stack"] = [int(n) for n in (port[2] or "").split()]
    if (preferred := rows.accept("Preferred path: (.+)")) and present(preferred[1]):
        entry["preferred_path_state"] = preferred[1]
    if (default := rows.accept("Default path: (.+)")) and present(default[1]):
        entry["default_path"] = default[1]


def _counters(rows: MplsLines, direction: str) -> Counters:
    counters = Counters()
    if counts := rows.accept(rf"{NUMBER} {direction} transit packets, {NUMBER} bytes"):
        if counts[1]:
            counters["transit_packets"] = int(counts[1])
        if counts[2]:
            counters["bytes"] = int(counts[2])
    if (drops := rows.accept(rf"{NUMBER} drops")) and drops[1]:
        counters["drops"] = int(drops[1])
    return counters


def _statistics(rows: MplsLines, entry: VirtualCircuit) -> None:
    if rows.accept("Dataplane:"):
        entry["dataplane"] = _dataplane(rows)
    if rows.accept("Rx Counters"):
        entry["rx_counters"] = _counters(rows, "input")
    if rows.accept("Tx Counters"):
        entry["tx_counters"] = _counters(rows, "output")
    if counts := rows.accept(
        rf"{NUMBER} VC FSM state transitions, Last {NUMBER} shown"
    ):
        if counts[1]:
            entry["state_transitions"] = int(counts[1])
        if counts[2]:
            entry["transitions_shown"] = int(counts[2])
        history: list[Transition] = []
        while event := rows.accept(r"([^:]+): (.+) -> (.+), (.+) \((.+) ago\)"):
            history.append(
                Transition(
                    event=event[1],
                    from_state=event[2],
                    to_state=event[3],
                    timestamp=event[4],
                    age=event[5],
                )
            )
        entry["history"] = history


@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn vpws vc id (?P<vc_id>\d+) detail",
    doc_template="show l2vpn evpn vpws vc id <vc-id> detail",
)
class ShowL2vpnEvpnVpwsVcDetailParser(
    BaseParser[
        ShowL2vpnEvpnVpwsVcDetailResult, "ShowL2vpnEvpnVpwsVcDetailResultWithNulls"
    ]
):
    """Parse VPWS virtual circuit details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnVpwsVcDetailResult:
        """Read VPWS virtual circuit details."""
        rows = MplsLines("\n".join(lines(output)))
        result = ShowL2vpnEvpnVpwsVcDetailResult(virtual_circuits={})
        while rows.line:
            header = rows.take(r"EVPN name: (.+), state: (.+), type: (.+)")
            key = rows.take(r"EVPN ID: (\d+)")
            entry = VirtualCircuit()
            if present(header[1]):
                entry["name"] = header[1]
            if present(header[2]):
                entry["state"] = header[2]
            if present(header[3]):
                entry["type"] = header[3]
            _service(rows, entry)
            _forwarding(rows, entry)
            _statistics(rows, entry)
            add(result["virtual_circuits"], key[1], entry, key[0])
        if not result["virtual_circuits"]:
            raise ValueError("No VPWS virtual circuits")
        return result
