"""Parse show mpls l2transport vc detail on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

from ._l2vpn import VcId, insert, interface
from ._mpls import LDP_ID, NUMBER, PLACEHOLDER, MplsLines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_l2transport_vc_detail import (
        ShowMplsL2transportVcDetailResultWithNulls,
    )


class Signaling(TypedDict):
    """Signaling peer, targeted hello, and last reported statuses."""

    protocol: NotRequired[str]
    peer: NotRequired[str]
    peer_state: NotRequired[str]
    hello_source_ldp_id: NotRequired[str]
    hello_destination: NotRequired[str]
    ldp_state: NotRequired[str]
    graceful_restart: NotRequired[str]
    non_stop_routing: NotRequired[str]
    local_status_tlv_support: NotRequired[str]
    remote_status_tlv_support: NotRequired[str]
    ldp_route_watch: NotRequired[str]
    label_status_state_machine: NotRequired[str]
    last_local_dataplane_status_received: NotRequired[str]
    last_bfd_dataplane_status_received: NotRequired[str]
    last_bfd_peer_monitor_status_received: NotRequired[str]
    last_local_ac_circuit_status_received: NotRequired[str]
    last_local_ac_circuit_status_sent: NotRequired[str]
    last_local_pw_circuit_status_received: NotRequired[str]
    last_local_ldp_tlv_status_sent: NotRequired[str]
    last_remote_ldp_tlv_status_received: NotRequired[str]
    last_remote_ldp_adjacency_status_received: NotRequired[str]


class Dataplane(TypedDict):
    """SSM identifiers and pseudowire ID."""

    ssm_segment_id: NotRequired[int]
    ssm_switch_id: NotRequired[int]
    status: NotRequired[str]
    pwid: NotRequired[int]


class Totals(TypedDict):
    """Packet or byte totals in both directions."""

    receive: NotRequired[int]
    send: NotRequired[int]
    sequence_errors: NotRequired[int]


class Statistics(TypedDict):
    """VC statistics with the printed transit qualifier."""

    packet_totals: NotRequired[Totals]
    byte_totals: NotRequired[Totals]
    packet_drops: NotRequired[Totals]
    transit_packet_totals: NotRequired[Totals]
    transit_byte_totals: NotRequired[Totals]
    transit_packet_drops: NotRequired[Totals]


class VirtualCircuit(TypedDict):
    """Local circuit, forwarding, signaling, and VC statistics."""

    local_interface: NotRequired[str]
    vfi: NotRequired[str]
    local_interface_state: NotRequired[str]
    line_protocol: NotRequired[str]
    local_circuit: NotRequired[str]
    local_circuit_state: NotRequired[str]
    interworking_type: NotRequired[str]
    status: NotRequired[str]
    last_error: NotRequired[str]
    output_interface: NotRequired[str]
    imposed_label_stack: NotRequired[list[int]]
    preferred_path: NotRequired[str]
    preferred_path_state: NotRequired[str]
    default_path: NotRequired[str]
    tunnel_label: NotRequired[str]
    next_hop: NotRequired[str]
    adjacency: NotRequired[bool]
    create_time: NotRequired[str]
    last_status_change_time: NotRequired[str]
    last_label_fsm_state_change_time: NotRequired[str]
    signaling: NotRequired[Signaling]
    local_label: NotRequired[int]
    remote_label: NotRequired[int]
    local_group_id: NotRequired[int]
    remote_group_id: NotRequired[int]
    local_mtu: NotRequired[int]
    remote_mtu: NotRequired[int]
    remote_interface_description: NotRequired[str]
    sequencing_receive: NotRequired[str]
    sequencing_send: NotRequired[str]
    control_word: NotRequired[str]
    control_word_configured: NotRequired[str]
    sso_descriptor: NotRequired[str]
    sso_local_label: NotRequired[int]
    dataplane: NotRequired[Dataplane]
    statistics: NotRequired[Statistics]


class ShowMplsL2transportVcDetailResult(TypedDict):
    """VC details by ID and destination."""

    virtual_circuits: dict[VcId, dict[NeighborAddress, VirtualCircuit]]


_LOCAL = (
    rf"Local interface: (VFI \S+|{INTERFACE_NAME}) ([^,]+)"
    r"(?:, line protocol ([^,]+), (\S+(?: VLAN \S+)?) (.+))?"
)
_DEST = rf"Destination address: ({IPV4_ADDRESS}), VC ID: (\d+), VC status: (.+)"
_OUTPUT = (
    rf"Output interface: ({INTERFACE_NAME}|{PLACEHOLDER}), "
    r"imposed label stack \{(\d+(?:\s+\d+)*)?\}"
)
_HELLO = rf"Targeted Hello: ({IPV4_ADDRESS})\(LDP Id\) -> ({IPV4_ADDRESS}), LDP is (.+)"
_STATUS = {
    "LDP route watch": "ldp_route_watch",
    "Label/status state machine": "label_status_state_machine",
    "Last local dataplane status rcvd": "last_local_dataplane_status_received",
    "Last BFD dataplane status rcvd": "last_bfd_dataplane_status_received",
    "Last BFD peer monitor status rcvd": "last_bfd_peer_monitor_status_received",
    "Last local AC circuit status rcvd": "last_local_ac_circuit_status_received",
    "Last local AC circuit status sent": "last_local_ac_circuit_status_sent",
    "Last local PW i/f circ status rcvd": "last_local_pw_circuit_status_received",
    "Last local LDP TLV status sent": "last_local_ldp_tlv_status_sent",
    "Last remote LDP TLV status rcvd": "last_remote_ldp_tlv_status_received",
    "Last remote LDP ADJ status rcvd": "last_remote_ldp_adjacency_status_received",
}
_TOTALS_LABEL = r"(?:transit )?(?:packet totals|byte totals|packet drops)"
_TOTALS = (
    rf"({_TOTALS_LABEL}):\s+"
    rf"receive {NUMBER}, (?:seq error {NUMBER}, )?send {NUMBER}"
)

# Keep recognizable rows even when their values are malformed. Unrelated
# messages must not interrupt the ordered lookahead between optional sections.
_VC_LABELS = {
    "Local interface",
    "Destination address",
    "Last error",
    "Output interface",
    "Preferred path",
    "Default path",
    "Tunnel label",
    "Next hop",
    "Create time",
    "Last label FSM state change time",
    "Signaling protocol",
    "Targeted Hello",
    "Graceful restart",
    "Non stop routing",
    "Status TLV support (local/remote)",
    *_STATUS,
    "MPLS VC labels",
    "Group ID",
    "MTU",
    "Remote interface description",
    "Sequencing",
    "Control Word",
    "SSO Descriptor",
    "Dataplane",
    "SSM segment/switch IDs",
    "VC statistics",
}
_VC_PREFIXES = tuple(label + " " for label in _VC_LABELS)


def _is_vc_row(line: str) -> bool:
    label, separator, value = line.partition(":")
    label = " ".join(label.split())
    if label in _VC_LABELS or re.match(
        rf"(?:Interworking type is|{_TOTALS_LABEL})\b", label
    ):
        return True
    if separator:
        # Counter values still identify a statistics row if its label is damaged.
        return bool(re.match(r"\s*receive .+, .*send ", value))
    return label in {"ip cef distributed", "No adjacency"} or label.startswith(
        _VC_PREFIXES
    )


def _local(lines: MplsLines) -> tuple[str, str, VirtualCircuit]:
    row = lines.take(_LOCAL)
    interworking = lines.accept(r"Interworking type is (.+)")
    dest = lines.take(_DEST)
    entry = VirtualCircuit()
    if has_value(row[2]):
        entry["local_interface_state"] = row[2]
    if has_value(dest[3]):
        entry["status"] = dest[3]
    if row[1].startswith("VFI "):
        entry["vfi"] = row[1][4:]
    else:
        entry["local_interface"] = interface(row[1])
    if row[3]:
        if has_value(row[3]):
            entry["line_protocol"] = row[3]
        if has_value(row[4]):
            entry["local_circuit"] = row[4]
        if has_value(row[5]):
            entry["local_circuit_state"] = row[5]
    if interworking and has_value(interworking[1]):
        entry["interworking_type"] = interworking[1]
    return dest[2], dest[1], entry


def _forwarding(lines: MplsLines, entry: VirtualCircuit) -> None:
    if (error := lines.accept("Last error: (.+)")) and has_value(error[1]):
        entry["last_error"] = error[1]
    # Older output places the interface after the tunnel label.
    port = lines.accept(_OUTPUT)
    if preferred := lines.accept(
        rf"Preferred path: (?:({INTERFACE_NAME}|{PLACEHOLDER})"
        r"(?:,\s+(.+))?|([^,]+))"
    ):
        if preferred[1] and has_value(preferred[1]):
            entry["preferred_path"] = interface(preferred[1])
        state = preferred[2] or preferred[3]
        if state and has_value(state):
            entry["preferred_path_state"] = state
    if (default := lines.accept("Default path: (.+)")) and has_value(default[1]):
        entry["default_path"] = default[1]
    _next_hop(lines, entry)
    port = port or lines.accept(_OUTPUT)
    if port:
        if has_value(port[1]):
            entry["output_interface"] = interface(port[1])
        entry["imposed_label_stack"] = [int(value) for value in (port[2] or "").split()]


def _next_hop(lines: MplsLines, entry: VirtualCircuit) -> None:
    if tunnel := lines.accept(r"Tunnel label: (\S+), next hop (\S+)"):
        if has_value(tunnel[1]):
            entry["tunnel_label"] = tunnel[1]
        if has_value(tunnel[2]):
            entry["next_hop"] = tunnel[2]
    elif hop := lines.accept(r"Next hop: (\S+)"):
        if has_value(hop[1]):
            entry["next_hop"] = hop[1]
    elif lines.accept("No adjacency"):
        entry["adjacency"] = False


def _statuses(lines: MplsLines, signaling: Signaling) -> None:
    if tlv := lines.accept(
        rf"Status TLV support \(local/remote\)\s*: ({PLACEHOLDER}|[^/]+)/(.+)"
    ):
        if has_value(tlv[1]):
            signaling["local_status_tlv_support"] = tlv[1]
        if has_value(tlv[2]):
            signaling["remote_status_tlv_support"] = tlv[2]
    while lines.line:
        label, _, value = lines.line.partition(":")
        field = _STATUS.get(" ".join(label.split()))
        if not field or not value.strip():
            break
        line = lines.take(r".+")[0]
        if has_value(value.strip()):
            insert(cast(dict, signaling), field, value.strip(), line)


def _signaling(lines: MplsLines, row: re.Match[str]) -> Signaling:
    signaling = Signaling()
    if has_value(row[1]):
        signaling["protocol"] = row[1]
    if row[2]:
        signaling["peer"] = row[2]
    if row[3] and has_value(row[3]):
        signaling["peer_state"] = row[3]
    if hello := lines.accept(_HELLO):
        signaling["hello_source_ldp_id"] = hello[1]
        signaling["hello_destination"] = hello[2]
        if has_value(hello[3]):
            signaling["ldp_state"] = hello[3]
    if (restart := lines.accept("Graceful restart: (.+)")) and has_value(restart[1]):
        signaling["graceful_restart"] = restart[1]
    if (routing := lines.accept("Non stop routing: (.+)")) and has_value(routing[1]):
        signaling["non_stop_routing"] = routing[1]
    _statuses(lines, signaling)
    return signaling


def _labels(lines: MplsLines, entry: VirtualCircuit) -> None:
    for label, field in (
        ("MPLS VC labels", "label"),
        ("Group ID", "group_id"),
        ("MTU", "mtu"),
    ):
        if row := lines.accept(
            rf"{label}: local {NUMBER}, remote (?:{NUMBER}|unassigned)"
        ):
            if row[1]:
                cast(dict, entry)["local_" + field] = int(row[1])
            if row[2]:
                cast(dict, entry)["remote_" + field] = int(row[2])
    if desc := lines.accept(r"Remote interface description:\s*(.*)"):
        if has_value(desc[1].strip('"')):
            entry["remote_interface_description"] = desc[1].strip('"')


def _times(lines: MplsLines, entry: VirtualCircuit) -> None:
    if times := lines.accept(r"Create time: (.+), last status change time: (.+)"):
        if has_value(times[1]):
            entry["create_time"] = times[1]
        if has_value(times[2]):
            entry["last_status_change_time"] = times[2]
    if fsm := lines.accept(r"Last label FSM state change time: (\S+)"):
        if has_value(fsm[1]):
            entry["last_label_fsm_state_change_time"] = fsm[1]


def _details(lines: MplsLines, entry: VirtualCircuit) -> None:
    _times(lines, entry)
    if row := lines.accept(
        rf"Signaling protocol: (\S+), peer (?:({LDP_ID})|{PLACEHOLDER})(?: (.+))?"
    ):
        entry["signaling"] = _signaling(lines, row)
    _labels(lines, entry)
    _control(lines, entry)
    if lines.accept("Dataplane:"):
        entry["dataplane"] = _dataplane(lines)


def _control(lines: MplsLines, entry: VirtualCircuit) -> None:
    if seq := lines.accept(r"Sequencing: receive (.+), send (.+)"):
        if has_value(seq[1]):
            entry["sequencing_receive"] = seq[1]
        if has_value(seq[2]):
            entry["sequencing_send"] = seq[2]
    if word := lines.accept(r"Control Word: (.+) \(configured: (.+)\)"):
        if has_value(word[1]):
            entry["control_word"] = word[1]
        if has_value(word[2]):
            entry["control_word_configured"] = word[2]
    if sso := lines.accept(rf"SSO Descriptor: (\S+), local label: {NUMBER}"):
        if has_value(sso[1]):
            entry["sso_descriptor"] = sso[1]
        if sso[2]:
            entry["sso_local_label"] = int(sso[2])


def _dataplane(lines: MplsLines) -> Dataplane:
    row = lines.take(
        rf"SSM segment/switch IDs: {NUMBER}/{NUMBER} \((.+)\), PWID: {NUMBER}"
    )
    data = Dataplane()
    if row[1]:
        data["ssm_segment_id"] = int(row[1])
    if row[2]:
        data["ssm_switch_id"] = int(row[2])
    if has_value(row[3]):
        data["status"] = row[3]
    if row[4]:
        data["pwid"] = int(row[4])
    return data


def _statistics(lines: MplsLines) -> Statistics:
    result: dict[str, Totals] = {}
    while row := lines.accept(_TOTALS):
        totals = Totals()
        if row[2]:
            totals["receive"] = int(row[2])
        if row[3]:
            totals["sequence_errors"] = int(row[3])
        if row[4]:
            totals["send"] = int(row[4])
        insert(result, row[1].replace(" ", "_"), totals, row[0])
    if not result:
        raise ValueError(f"Expected VC statistics: {lines.line}")
    return cast(Statistics, result)


@register(OS.CISCO_IOS, "show mpls l2transport vc detail")
@register(
    OS.CISCO_IOSXE,
    r"show mpls l2transport vc (?P<vc_id>\d+) detail",
    doc_template="show mpls l2transport vc <vc-id> detail",
)
@register(OS.CISCO_IOSXE, "show mpls l2transport vc detail")
class ShowMplsL2transportVcDetailParser(
    BaseParser[
        ShowMplsL2transportVcDetailResult, "ShowMplsL2transportVcDetailResultWithNulls"
    ]
):
    """Parse show mpls l2transport vc detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowMplsL2transportVcDetailResult:
        """Read show mpls l2transport vc detail output."""
        lines = MplsLines("\n".join(filter(_is_vc_row, output.splitlines())))
        lines.accept("ip cef distributed")
        circuits: dict[str, dict[str, VirtualCircuit]] = {}
        while lines.line:
            heading = lines.line
            vc_id, peer, entry = _local(lines)
            _forwarding(lines, entry)
            _details(lines, entry)
            if lines.accept("VC statistics:"):
                entry["statistics"] = _statistics(lines)
            insert(circuits.setdefault(vc_id, {}), peer, entry, heading)
        if not circuits:
            raise ValueError("No L2 transport VC details")
        return ShowMplsL2transportVcDetailResult(virtual_circuits=circuits)
