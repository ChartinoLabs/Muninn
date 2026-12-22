"""Parse IOS-XR show mpls ldp igp sync."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._ldp import parse_vrf
from ._mpls import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_ldp_igp_sync import (
        ShowMplsLdpIgpSyncResultWithNulls,
    )

PeerId = Annotated[
    str, SchemaDoc("Peer LDP router ID and label space ID separated by a colon.")
]


class SyncPeer(TypedDict):
    """Peer flags shown in parentheses after the LDP identifier."""

    flags: NotRequired[str]


class Sync(TypedDict):
    """IGP synchronization per interface."""

    vrf_id: str
    delay_seconds: NotRequired[int]
    delay_status: NotRequired[str]
    status: NotRequired[str]
    reason: NotRequired[str]
    peers: NotRequired[dict[PeerId, SyncPeer]]


def _field(entry: Sync, line: str) -> None:
    if m := re.fullmatch(r"Sync delay: (.+)", line):
        if m[1].endswith(" sec"):
            entry["delay_seconds"] = int(m[1].removesuffix(" sec"))
        else:
            entry["delay_status"] = m[1]
    elif m := re.fullmatch(r"Sync status: ([^(]+?)(?: \((.+)\))?", line):
        entry["status"] = m[1]
        if m[2]:
            entry["reason"] = m[2]
    elif re.match(rf"{IP_ADDRESS}:", line):
        m = re.fullmatch(rf"({IP_ADDRESS}:\d+)(?:\s+\(([^)]+)\))?", line)
        if not m:
            raise ValueError("Invalid sync peer")
        peers = entry.setdefault("peers", {})
        if m[1] in peers:
            raise ValueError("Duplicate sync peer")
        peers[m[1]] = {"flags": m[2]} if m[2] else {}


@register(OS.CISCO_IOSXR, "show mpls ldp igp sync")
class ShowMplsLdpIgpSyncParser(
    BaseParser[
        dict[VrfName, dict[InterfaceName, Sync]], "ShowMplsLdpIgpSyncResultWithNulls"
    ]
):
    """Parse mpls ldp igp sync output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> dict[VrfName, dict[InterfaceName, Sync]]:
        """Return structured mpls ldp igp sync data."""
        result: dict[VrfName, dict[InterfaceName, Sync]] = {}
        pending = None
        entry = None
        for raw in output.splitlines():
            line = raw.strip()
            if m := re.fullmatch(rf"({INTERFACE_NAME}):", line):
                if pending:
                    raise ValueError("Missing synchronization VRF")
                pending = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
                entry = None
            elif line.startswith("VRF:"):
                vrf, identifier = parse_vrf(line)
                interfaces = result.setdefault(vrf, {})
                if not pending or pending in interfaces:
                    raise ValueError("Missing or duplicate IGP sync interface")
                entry = interfaces[pending] = Sync(vrf_id=identifier)
                pending = None
            elif entry is not None:
                _field(entry, line)
        if not result or pending:
            raise ValueError("Missing IGP sync interface or VRF")
        return result
