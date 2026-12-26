"""Parser for Junos 'show ldp session' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._mpls_fields import (
    insert,
    junos_lines,
    read_fields,
    store_fields,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ldp_session_detail import (
        ShowLdpSessionDetailResultWithNulls,
    )


class LdpSessionEntry(TypedDict, total=False):
    """Peer state, timers, capabilities, and advertised next hops."""

    address: str
    state: str
    connection: str
    hold_time: int | str
    session_id: str
    next_keepalive_seconds: int | str
    mode: str
    maximum_pdu: int
    configured_hold_time: int | str
    neighbor_count: int
    neighbor_types: str
    keepalive_interval: int
    connect_retry_interval: int
    local_address: str
    remote_address: str
    up_for: str
    last_down_ago: str
    reason: str
    number_of_session_flaps: int
    capabilities_advertised: str
    capabilities_received: str
    protection: str
    session_flags: str
    local_restart: str
    local_helper_mode: str
    remote_restart: str
    remote_helper_mode: str
    remote_reconnect_time: int
    local_maximum_neighbor_reconnect_time_ms: int
    local_maximum_neighbor_recovery_time_ms: int
    local_label_advertisement_mode: str
    remote_label_advertisement_mode: str
    negotiated_label_advertisement_mode: str
    mtu_discovery: str
    nonstop_routing_state: str
    next_hop_addresses_received: list[str]


class ShowLdpSessionDetailResult(TypedDict):
    """LDP sessions by peer transport address."""

    sessions: dict[NeighborAddress, LdpSessionEntry]


_HEADER = re.compile(
    rf"Address: (?P<address>{IPV4_ADDRESS}), State: (?P<state>[^,]+), "
    r"Connection: (?P<connection>[^,]+), Hold time: (?P<hold_time>\S+)"
)
_DETAILS = (
    re.compile(r"Session ID: (?P<session_id>\S+)"),
    re.compile(r"Next keepalive in (?P<next_keepalive_seconds>\S+) seconds"),
    re.compile(
        r"(?P<mode>\S+), Maximum PDU: (?P<maximum_pdu>\S+), "
        r"Hold time: (?P<configured_hold_time>\S+), Neighbor count: "
        r"(?P<neighbor_count>\S+)"
    ),
    re.compile(r"Neighbor types: (?P<neighbor_types>.+)"),
    re.compile(
        r"Keepalive interval: (?P<keepalive_interval>\S+), "
        r"Connect retry interval: (?P<connect_retry_interval>\S+)"
    ),
    re.compile(
        r"Local address: (?P<local_address>\S+), Remote address: "
        r"(?P<remote_address>\S+)"
    ),
    re.compile(r"Up for (?P<up_for>.+)"),
    re.compile(r"Last down (?P<last_down_ago>.+) ago; Reason: (?P<reason>.+)"),
    re.compile(r"Number of session flaps: (?P<number_of_session_flaps>\S+)"),
    re.compile(r"Capabilities advertised: (?P<capabilities_advertised>.+)"),
    re.compile(r"Capabilities received: (?P<capabilities_received>.+)"),
    re.compile(r"Protection: (?P<protection>.+)"),
    re.compile(r"Session flags: (?P<session_flags>.+)"),
    re.compile(
        r"Local - Restart: (?P<local_restart>\S+), Helper mode: "
        r"(?P<local_helper_mode>\S+)"
    ),
    re.compile(
        r"Remote - Restart: (?P<remote_restart>\S+), Helper mode: "
        r"(?P<remote_helper_mode>[^,\s]+)"
        r"(?:, Reconnect time: (?P<remote_reconnect_time>\S+))?"
    ),
    re.compile(
        r"Local maximum neighbor reconnect time: "
        r"(?P<local_maximum_neighbor_reconnect_time_ms>\S+) msec"
    ),
    re.compile(
        r"Local maximum neighbor recovery time: "
        r"(?P<local_maximum_neighbor_recovery_time_ms>\S+) msec"
    ),
    re.compile(
        r"Local Label Advertisement mode: (?P<local_label_advertisement_mode>.+)"
    ),
    re.compile(
        r"Remote Label Advertisement mode: (?P<remote_label_advertisement_mode>.+)"
    ),
    re.compile(
        r"Negotiated Label Advertisement mode: "
        r"(?P<negotiated_label_advertisement_mode>.+)"
    ),
    re.compile(r"MTU discovery: (?P<mtu_discovery>.+)"),
    re.compile(r"Nonstop routing state: (?P<nonstop_routing_state>.+)"),
)


@register(
    OS.JUNIPER_JUNOS,
    r"show ldp session (?P<address>[\dA-Fa-f.:]+) detail",
    doc_template="show ldp session <address> detail",
)
class ShowLdpSessionDetailParser(
    BaseParser[ShowLdpSessionDetailResult, "ShowLdpSessionDetailResultWithNulls"]
):
    """Parse Junos 'show ldp session' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowLdpSessionDetailResult:
        """Keep optional restart, uptime, and failure data with their peer."""
        sessions: dict[str, LdpSessionEntry] = {}
        entry: dict[str, object] | None = None
        addresses: list[str] | None = None
        for line in junos_lines(output, r"show ldp session \S+ detail"):
            if header := _HEADER.fullmatch(line):
                entry = {}
                store_fields(entry, header, LdpSessionEntry)
                insert(sessions, header["address"], cast(LdpSessionEntry, entry), line)
                addresses = None
            elif entry is None:
                raise ValueError(f"Missing LDP session header: {line}")
            elif line == "Next-hop addresses received:":
                addresses = []
                insert(entry, "next_hop_addresses_received", addresses, line)
            elif addresses is not None and re.fullmatch(IPV4_ADDRESS, line):
                addresses.append(line)
            else:
                addresses = None
                read_fields(entry, line, _DETAILS, LdpSessionEntry)
        if not sessions:
            raise ValueError("No LDP session details found")
        return ShowLdpSessionDetailResult(sessions=sessions)
