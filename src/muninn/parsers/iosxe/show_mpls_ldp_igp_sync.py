"""Parse IOS-XE show mpls ldp igp sync."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import LDP_ID, MplsLines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_ldp_igp_sync import (
        ShowMplsLdpIgpSyncResultWithNulls,
    )


class Sync(TypedDict):
    """LDP and IGP synchronization on an interface."""

    ldp_configured: bool
    sync_enabled: bool
    status: NotRequired[str]
    peer_reachable: NotRequired[bool]
    delay_seconds: NotRequired[int]
    delay_remaining_seconds: NotRequired[int]
    igp_holddown_ms: NotRequired[int]
    igp_holddown_infinite: NotRequired[bool]
    peer_ldp_id: NotRequired[str]
    igp_enabled: NotRequired[str]


_CONFIG = r"LDP (not )?configured;\s+(?:SYNC|LDP-IGP Synchronization) (not )?enabled\."
_STATUS = r"(?:SYNC|Sync) status: (sync (?:not )?achieved); peer (not )?reachable\."
_DELAY = r"Sync delay time: (\d+) seconds \((\d+) seconds left\)"


def _sync(lines: MplsLines) -> Sync:
    config = lines.take(_CONFIG)
    entry = Sync(ldp_configured=not config[1], sync_enabled=not config[2])
    if not entry["sync_enabled"]:
        return entry
    status = lines.take(_STATUS)
    entry["status"] = status[1]
    entry["peer_reachable"] = not status[2]
    if delay := lines.accept(_DELAY):
        entry["delay_seconds"] = int(delay[1])
        entry["delay_remaining_seconds"] = int(delay[2])
    hold = lines.take(r"IGP holddown time: (?:infinite|(\d+) milliseconds)\.")
    if hold[1]:
        entry["igp_holddown_ms"] = int(hold[1])
    else:
        entry["igp_holddown_infinite"] = True
    if peer := lines.accept(rf"Peer LDP Ident: ({LDP_ID})"):
        entry["peer_ldp_id"] = peer[1]
    entry["igp_enabled"] = lines.take(r"IGP enabled: (.+)")[1]
    return entry


@register(OS.CISCO_IOSXE, "show mpls ldp igp sync all")
@register(OS.CISCO_IOSXE, "show mpls ldp igp sync")
class ShowMplsLdpIgpSyncParser(
    BaseParser[dict[InterfaceName, Sync], "ShowMplsLdpIgpSyncResultWithNulls"]
):
    """Parse synchronization status by interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> dict[InterfaceName, Sync]:
        """Read the synchronization block for each interface."""
        lines = MplsLines(output)
        result: dict[InterfaceName, Sync] = {}
        while lines.line:
            row = lines.take(rf"({INTERFACE_NAME}):")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            if name in result:
                raise ValueError(f"Duplicate sync interface: {row[0]}")
            result[name] = _sync(lines)
        if not result:
            raise ValueError("No LDP synchronization interfaces")
        return result
