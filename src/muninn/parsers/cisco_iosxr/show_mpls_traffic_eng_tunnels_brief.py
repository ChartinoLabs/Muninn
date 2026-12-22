"""Parse IOS-XR show mpls traffic-eng tunnels brief."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_traffic_eng_tunnels_brief import (
        ShowMplsTrafficEngTunnelsBriefResultWithNulls,
    )

TunnelName = Annotated[str, SchemaDoc("Tunnel name.")]
DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]


class Summary(TypedDict):
    """Preserve repeated names and overlapping LSPs without assuming uniqueness."""

    status: list[str]
    state: list[str]


ShowMplsTrafficEngTunnelsBriefResult = dict[
    TunnelName, dict[DestinationAddress, Summary]
]


@register(OS.CISCO_IOSXR, "show mpls traffic-eng tunnels brief")
class ShowMplsTrafficEngTunnelsBriefParser(
    BaseParser[
        ShowMplsTrafficEngTunnelsBriefResult,
        "ShowMplsTrafficEngTunnelsBriefResultWithNulls",
    ]
):
    """Parse tunnel status and state by name and destination."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngTunnelsBriefResult:
        """Return tunnel status and state by name and destination."""
        result: ShowMplsTrafficEngTunnelsBriefResult = {}
        for line in output.splitlines():
            match = re.fullmatch(
                r"(.+?)\s+([\da-fA-F]*[.:][\da-fA-F:.]+)\s+(\S+)\s+(\S+)", line.strip()
            )
            if match:
                name, destination, status, state = match.groups()
                row = result.setdefault(name, {}).setdefault(
                    destination, Summary(status=[], state=[])
                )
                row["status"].append(status)
                row["state"].append(state)
        if not result:
            msg = "No tunnel status and state by name and destination found"
            raise ValueError(msg)
        return result
