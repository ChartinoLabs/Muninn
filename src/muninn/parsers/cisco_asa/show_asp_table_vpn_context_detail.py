"""Parse Cisco ASA ``show asp table vpn-context detail``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._fields import is_placeholder, named_blocks
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_asp_table_vpn_context_detail import (
        ShowAspTableVpnContextDetailResultWithNulls,
    )


class VpnContext(TypedDict, total=False):
    """VPN state and packet counters."""

    peer_ip: str
    pointer: str
    state: str
    flags: str
    sa: str
    spi: str
    group: str
    packets: int
    bad_packets: int
    bad_spi: int
    spoof: int
    bad_crypto: int
    rekey_pkt: int
    rekey_call: int
    vpn_filter: str


class ShowAspTableVpnContextDetailResult(TypedDict):
    """VPN contexts keyed by their hexadecimal ID."""

    contexts: dict[Annotated[str, SchemaDoc("VPN CTX identifier.")], VpnContext]


_COUNTERS = {
    "Pkts": "packets",
    "Bad Pkts": "bad_packets",
    "Bad SPI": "bad_spi",
    "Spoof": "spoof",
    "Bad Crypto": "bad_crypto",
    "Rekey Pkt": "rekey_pkt",
    "Rekey Call": "rekey_call",
}
_FIELDS = {"Peer IP", "Pointer", "State", "Flags", "SA", "SPI", "Group", "VPN Filter"}


def _context(rows: list[str]) -> VpnContext:
    values: dict[str, str | int] = {}
    seen: set[str] = set()
    for line in rows:
        label, sep, value = map(str.strip, line.partition("="))
        key = _COUNTERS.get(label, label.lower().replace(" ", "_"))
        if (
            not sep
            or not value
            or label in seen
            or label not in _FIELDS | _COUNTERS.keys()
        ):
            raise ValueError(f"Invalid VPN field: {line}")
        seen.add(label)
        if is_placeholder(value) or value == "<none>":
            continue
        if label in _FIELDS:
            values[key] = value
        elif value.isdecimal():
            values[key] = int(value)
        else:
            raise ValueError(f"Invalid VPN row: {line}")
    if not values:
        raise ValueError("Missing VPN context fields")
    return cast(VpnContext, values)


@register(OS.CISCO_ASA, "show asp table vpn-context detail")
class ShowAspTableVpnContextDetailParser(
    BaseParser[
        ShowAspTableVpnContextDetailResult,
        "ShowAspTableVpnContextDetailResultWithNulls",
    ]
):
    """Parser for Cisco ASA ``show asp table vpn-context detail``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowAspTableVpnContextDetailResult:
        """Parse ``show asp table vpn-context detail`` CLI output."""
        blocks = named_blocks(cli_lines(output), re.compile(r"VPN CTX\s*=\s*(\S+)"))
        return {"contexts": {key: _context(rows) for key, rows in blocks.items()}}
