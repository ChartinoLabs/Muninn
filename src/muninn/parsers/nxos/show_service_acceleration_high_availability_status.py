"""Parse 'show service-acceleration high-availability status' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

from ._cli import text_cells
from ._routing import MISSING, fields, insert, interface_name, present
from ._tables import raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_service_acceleration_high_availability_status import (
        ShowServiceAccelerationHighAvailabilityStatusResultWithNulls,
    )


class Peer(TypedDict, total=False):
    """Peer service and HA states with any printed reason."""

    peer_service_state: str
    ha_state_with_peer: str
    reason: str


class ShowServiceAccelerationHighAvailabilityStatusResult(TypedDict, total=False):
    """Service HA configuration and peer status."""

    service_system: str
    ha_source_interface: str
    ha_source_address: str
    ha_admin_state: str
    agent_status_for_service_firewall: str
    agent_ha_status: str
    peers: dict[NeighborAddress, Peer]


_FIELDS = (
    r"Service System: (?P<service_system>.+)",
    rf"HA Source Interface: (?P<ha_source_interface>{INTERFACE_NAME}|{MISSING}) "
    rf"\((?P<ha_source_address>{IPV4_ADDRESS}|{MISSING})\)",
    r"HA Admin State: (?P<ha_admin_state>.+)",
    r"Agent Status for Service Firewall: (?P<agent_status_for_service_firewall>.+)",
    r"Agent HA Status: (?P<agent_ha_status>.+)",
)


def _peers(rows: list[str]) -> dict[str, Peer]:
    if (
        not rows
        or " ".join(rows[0].split())
        != "PeerIP Peer Service State HA State with Peer Reason"
    ):
        raise ValueError(f"Invalid peer headings: {rows[:1]}")
    offsets = (
        0,
        rows[0].index("Peer Service"),
        rows[0].index("HA State"),
        rows[0].index("Reason"),
    )
    peers: dict[str, Peer] = {}
    for row in rows[1:]:
        if SEPARATOR_DASH_SPACE_RE.fullmatch(row):
            continue
        address, state, ha_state, reason = text_cells(row, offsets)
        if not re.fullmatch(IPV4_ADDRESS, address):
            raise ValueError(f"Invalid service peer: {row}")
        entry: Peer = {}
        if present(state):
            entry["peer_service_state"] = state
        if present(ha_state):
            entry["ha_state_with_peer"] = ha_state
        if present(reason):
            entry["reason"] = reason
        insert(peers, address, entry, row)
    return peers


@register(OS.CISCO_NXOS, "show service-acceleration high-availability status")
class ShowServiceAccelerationHighAvailabilityStatusParser(
    BaseParser[
        ShowServiceAccelerationHighAvailabilityStatusResult,
        "ShowServiceAccelerationHighAvailabilityStatusResultWithNulls",
    ]
):
    """Parse 'show service-acceleration high-availability status' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.SECURITY, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowServiceAccelerationHighAvailabilityStatusResult:
        """Parse the CLI output."""
        rows = [row.strip() for row in raw_lines(output)]
        end = rows.index("Peers:") if "Peers:" in rows else len(rows)
        result = cast(
            ShowServiceAccelerationHighAvailabilityStatusResult,
            fields(rows[:end], _FIELDS, ha_source_interface=interface_name),
        )
        if end < len(rows):
            result["peers"] = _peers(rows[end + 1 :])
        if not result:
            raise ValueError("Missing service HA status")
        return result
