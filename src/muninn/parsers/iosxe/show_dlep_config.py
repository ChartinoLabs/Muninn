"""Parse IOS-XE DLEP configuration by interface."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, cli_lines, named_blocks, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dlep_config import ShowDlepConfigResultWithNulls


class DlepTimers(TypedDict, total=False):
    """Heartbeat, discovery, and acknowledgment settings."""

    missed_heartbeat_threshold: int
    peer_terminate_ack_timeout_seconds: int
    heartbeat_interval_seconds: int
    discovery_interval_seconds: int
    session_ack_timeout_seconds: int
    neighbor_activity_timeout_seconds: int
    neighbor_down_ack_timeout_seconds: int


class DlepConfig(TypedDict, total=False):
    """Peer and transport configuration for one interface."""

    peer_description: str
    dlep_version: str
    dlep_local_ip: Annotated[str, SchemaDoc("Local IP address and port.")]
    dlepv27_tcp_port: int
    virtual_template: int
    timers: DlepTimers


class ShowDlepConfigResult(TypedDict):
    """DLEP configuration blocks."""

    blocks: dict[InterfaceName, DlepConfig]


_FIELDS = {
    "DLEP Peer Description": "peer_description",
    "DLEP Version": "dlep_version",
    "DLEP Local IP": "dlep_local_ip",
    "DLEPv27 TCP Port": "dlepv27_tcp_port",
    "Virtual template": "virtual_template",
}
_TIMERS = {
    "Missed heartbeat threshold": "missed_heartbeat_threshold",
    "Peer Terminate ACK timeout": "peer_terminate_ack_timeout_seconds",
    "Heartbeat interval": "heartbeat_interval_seconds",
    "Discovery interval": "discovery_interval_seconds",
    "Session Ack timeout": "session_ack_timeout_seconds",
    "Neighbor activity timeout": "neighbor_activity_timeout_seconds",
    "Neighbor Down ACK timeout": "neighbor_down_ack_timeout_seconds",
}


def _config(lines: list[str]) -> DlepConfig:
    settings: list[str] = []
    timers: list[str] = []
    for line in lines:
        if line in {
            "Timers (all values are in seconds):",
            "Dlepv27 Applicable configs(in seconds):",
        }:
            continue
        if line.startswith("DLEP Peer Description "):
            settings.append(line.replace("Description ", "Description: ", 1))
            continue
        for item in line.split(","):
            label, sep, value = item.partition("=")
            label = label.strip()
            if not sep or label not in _FIELDS and label not in _TIMERS:
                raise ValueError(f"Invalid DLEP configuration: {line}")
            rows = timers if label in _TIMERS else settings
            rows.append(f"{label}: {value.strip()}")
    fields = read_fields(
        settings, _FIELDS, {"dlepv27_tcp_port", "virtual_template"}, strict=True
    )
    config = cast(DlepConfig, fields)
    if values := read_fields(timers, _TIMERS, set(_TIMERS.values()), strict=True):
        config["timers"] = cast(DlepTimers, values)
    if not config:
        raise ValueError(f"Missing DLEP configuration: {lines}")
    return config


@register(
    OS.CISCO_IOSXE,
    rf"show dlep config (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show dlep config <interface>",
)
class ShowDlepConfigParser(
    BaseParser[ShowDlepConfigResult, "ShowDlepConfigResultWithNulls"]
):
    """Parse DLEP peer configuration and timers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowDlepConfigResult:
        """Read the configuration under each interface heading."""
        heading = re.compile(r"DLEP Configuration for (\S+)")
        blocks: dict[str, DlepConfig] = {}
        for name, lines in named_blocks(cli_lines(output), heading).items():
            interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
            add(blocks, interface, _config(lines), name)
        return {"blocks": blocks}
