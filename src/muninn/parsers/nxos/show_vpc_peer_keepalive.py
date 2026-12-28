"""Parse NX-OS show vpc peer-keepalive output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import insert, lines
from ._fields import add_field, field_value

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vpc_peer_keepalive import (
        ShowVpcPeerKeepaliveResultWithNulls,
    )


class Parameters(TypedDict, total=False):
    """Configured peer-keepalive parameters."""

    destination: str
    interval_ms: int
    timeout_seconds: int
    hold_timeout_seconds: int
    vrf: str
    udp_port: int
    tos: int


class ShowVpcPeerKeepaliveResult(TypedDict, total=False):
    """Peer reachability, transmit and receive details, and parameters."""

    keepalive_status: str
    peer_alive_seconds: int
    peer_alive_ms: int
    last_update_seconds: int
    last_update_ms: int
    send_status: str
    last_send_at: str
    sent_on_interface: str
    receive_status: str
    last_receive_at: str
    received_on_interface: str
    parameters: Parameters


_TIMES = {"Peer is alive for": "peer_alive", "Last update from peer": "last_update"}
_UNITS = {"interval": "msec", "timeout": "seconds", "hold_timeout": "seconds"}


def _parameter(data: dict[str, object], line: str) -> None:
    label, value = field_value(line)
    key = label.removeprefix("Keepalive ").lower().replace(" ", "_")
    if key in _UNITS:
        unit = _UNITS[key]
        if populated(value) and not value.endswith(" " + unit):
            raise ValueError(line)
        value = value.removesuffix(" " + unit)
        key += "_ms" if unit == "msec" else "_seconds"
    add_field(data, Parameters, key, value, line)


def _status(data: dict[str, object], line: str) -> None:
    label, value = field_value(line)
    if label in _TIMES:
        if not populated(value):
            return
        if not (m := re.fullmatch(r"\((\S+)\) seconds, \((\S+)\) msec", value)):
            raise ValueError(line)
        for unit, part in zip(("seconds", "ms"), m.groups(), strict=True):
            if part != "-n-a-":
                add_field(
                    data,
                    ShowVpcPeerKeepaliveResult,
                    _TIMES[label] + "_" + unit,
                    part,
                    line,
                )
        return
    key = label.lower().replace(" ", "_")
    if key in {"sent_on_interface", "received_on_interface"} and populated(value):
        value = canonical_interface_name(value, os=OS.CISCO_NXOS)
    add_field(data, ShowVpcPeerKeepaliveResult, key, value, line)


@register(OS.CISCO_NXOS, "show vpc peer-keepalive")
class ShowVpcPeerKeepaliveParser(
    BaseParser[ShowVpcPeerKeepaliveResult, "ShowVpcPeerKeepaliveResultWithNulls"]
):
    """Parse show vpc peer-keepalive on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPC})

    @classmethod
    def parse(cls, output: str) -> ShowVpcPeerKeepaliveResult:
        """Read the CLI output."""
        rows = lines(output, "show vpc peer-keepalive")
        heading = next(rows, "")
        if not (m := re.fullmatch(r"vPC keep-alive status\s*:\s*(.+)", heading)):
            raise ValueError(f"Invalid keepalive status: {heading}")
        result: dict[str, object] = {}
        add_field(result, ShowVpcPeerKeepaliveResult, "keepalive_status", m[1], heading)
        parameters: dict[str, object] = {}
        for line in rows:
            if line == "vPC Keep-alive parameters":
                insert(result, "parameters", parameters, line)
            elif not line.startswith("--"):
                raise ValueError(line)
            elif "parameters" in result:
                _parameter(parameters, line[2:])
            else:
                _status(result, line[2:])
        if not result:
            raise ValueError("Missing keepalive status")
        return cast(ShowVpcPeerKeepaliveResult, result)
