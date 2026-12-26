"""IOS-XR L2VPN protection states by main interface and instance."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder, wrapped_row
from ._igp_lines import Lines
from ._mpls import IP_ADDRESS
from .show_l2vpn_forwarding import WireId

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_forwarding_protection_main_interface import (  # noqa: E501
        ResultWithNulls,
    )

Instance = Annotated[str, SchemaDoc("Protection instance number.")]
Vfi = Annotated[str, SchemaDoc("Virtual forwarding instance name.")]


class Protection(TypedDict, total=False):
    """State of a reported protection instance."""

    state: str


States = dict[Instance, Protection]


class Result(TypedDict, total=False):
    """Protection instances under VFIs and pseudowires."""

    vfis: dict[Vfi, States]
    pseudowires: dict[NeighborAddress, dict[WireId, States]]


@register(
    OS.CISCO_IOSXR,
    (
        r"show l2vpn forwarding protection main-interface "
        r"location (?P<location>[^\s|]+)"
    ),
    doc_template="show l2vpn forwarding protection main-interface location <location>",
)
class ShowL2vpnForwardingProtectionMainInterfaceParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read L2VPN protection states by main interface and instance."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        lines.require(r"Main Interface ID\s+Instance\s+State")
        lines.require(r"-+\s+-+\s+-+")
        result: Result = {}
        while lines.line:
            name = rf"(?:VFI:(\S+)|PW:({IP_ADDRESS}),(\d+))"
            row = wrapped_row(lines, name, 33)
            m = re.fullmatch(rf"{name}\s+(\d+)(?:\s+(.+))?", row)
            if not m:
                raise ValueError(row)
            if m[1]:
                states = result.setdefault("vfis", {}).setdefault(m[1], {})
            else:
                wires = result.setdefault("pseudowires", {}).setdefault(m[2], {})
                states = wires.setdefault(m[3], {})
            check_new(states, m[4], m[0])
            states[m[4]] = {} if not m[5] or placeholder(m[5]) else {"state": m[5]}
        if not result:
            raise ValueError("Missing protection instances")
        return result
