"""Parse IOS-XE telemetry connection details."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, labeled_fields
from .show_telemetry_connection_all import ConnectionIndex

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_connection_detail import (
        ShowTelemetryConnectionDetailResultWithNulls,
    )


class ConnectionDetail(TypedDict):
    """Peer, transport, and state for one connection."""

    peer_address: NotRequired[str]
    port: NotRequired[int]
    source_address: NotRequired[str]
    type: NotRequired[str]
    state: str
    state_description: NotRequired[str]
    peer_id: NotRequired[str]
    receiver_name: NotRequired[str]
    transport: NotRequired[str]
    use_count: NotRequired[int]
    state_change_time: NotRequired[str]


class ShowTelemetryConnectionDetailResult(TypedDict):
    """Connections by VRF and connection index."""

    vrfs: dict[VrfName, dict[ConnectionIndex, ConnectionDetail]]


_LABELS = {
    "Peer Address": "peer_address",
    "Port": "port",
    "VRF": "vrf",
    "Source Address": "source_address",
    "Type": "type",
    "State": "state",
    "State Description": "state_description",
    "Peer ID": "peer_id",
    "Receiver Name": "receiver_name",
    "Transport": "transport",
    "Use Count": "use_count",
    "State Change Time": "state_change_time",
}


@register(
    OS.CISCO_IOSXE,
    r"show telemetry connection (?P<index>\d+) detail",
    doc_template="show telemetry connection <index> detail",
)
class ShowTelemetryConnectionDetailParser(
    BaseParser[
        ShowTelemetryConnectionDetailResult,
        "ShowTelemetryConnectionDetailResultWithNulls",
    ]
):
    """Parse IOS-XE telemetry connection details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryConnectionDetailResult:
        """Group each connection under its reported VRF."""
        result = ShowTelemetryConnectionDetailResult(vrfs={})
        for header, lines in blocks(cli_lines(output), r"Index\s*:\s*(\d+)"):
            fields = labeled_fields(lines, _LABELS, {"port", "use_count"})
            if "vrf" not in fields or "state" not in fields:
                raise ValueError(f"Incomplete connection: {header[0]}")
            entries = result["vrfs"].setdefault(str(fields.pop("vrf")), {})
            add(entries, header[1], cast(ConnectionDetail, fields), header[0])
        if not result["vrfs"]:
            raise ValueError("Missing connections")
        return result
