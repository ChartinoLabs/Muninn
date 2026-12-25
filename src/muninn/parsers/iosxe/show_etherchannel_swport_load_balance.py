"""Parser for 'show etherchannel swport load-balance' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._lag import present
from muninn.parsers.iosxe.show_etherchannel_load_balance import Protocol
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_etherchannel_swport_load_balance import (
        ShowEtherchannelSwportLoadBalanceResultWithNulls,
    )

_PROTOCOL_RE = re.compile(r"^\s*(?P<protocol>[^:\s]+)\s*:\s*(?P<address>.*)$")

_CONFIG_HEADER = "EtherChannel Load-Balancing Configuration"
_TABLE_HEADER = "EtherChannel Load-Balancing Addresses Used Per-Protocol:"


class ProtocolEntry(TypedDict, total=False):
    """Load-balancing address printed for a protocol."""

    address: str


class ShowEtherchannelSwportLoadBalanceResult(TypedDict, total=False):
    """Switchport load-balancing method and protocol entries."""

    method: str
    per_protocol: dict[Protocol, ProtocolEntry]


def _parse_per_protocol(lines: list[str]) -> dict[str, ProtocolEntry]:
    """Extract per-protocol load-balancing addresses from output lines."""
    per_protocol: dict[str, ProtocolEntry] = {}
    for line in lines:
        match = _PROTOCOL_RE.fullmatch(line)
        if not match or match["protocol"] in per_protocol:
            raise ValueError(f"Invalid or duplicate protocol row: {line}")
        entry = ProtocolEntry()
        address = match["address"].strip()
        if present(address):
            entry["address"] = address
        per_protocol[match["protocol"]] = entry
    return per_protocol


@register(OS.CISCO_IOSXE, "show etherchannel swport load-balance")
class ShowEtherchannelSwportLoadBalanceParser(
    BaseParser[
        ShowEtherchannelSwportLoadBalanceResult,
        "ShowEtherchannelSwportLoadBalanceResultWithNulls",
    ],
):
    """Parser for 'show etherchannel swport load-balance' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowEtherchannelSwportLoadBalanceResult:
        """Read the method and each reported protocol."""
        lines = cli_lines(output)
        if not lines or lines[0] != _CONFIG_HEADER + ":":
            raise ValueError(f"Unexpected load-balancing header: {lines[:1]}")
        lines.pop(0)
        result = ShowEtherchannelSwportLoadBalanceResult()
        if lines and lines[0] != _TABLE_HEADER:
            if len(lines) > 1 and lines[1] != _TABLE_HEADER:
                raise ValueError(f"Unexpected method rows: {lines[:2]}")
            method = lines.pop(0)
            if present(method):
                if not re.fullmatch(r"[^:\s]+", method):
                    raise ValueError(f"Invalid load-balancing method: {method}")
                result["method"] = method
        if lines:
            if protocols := _parse_per_protocol(lines[1:]):
                result["per_protocol"] = protocols
        if not result:
            raise ValueError("Missing load-balancing configuration")
        return result
