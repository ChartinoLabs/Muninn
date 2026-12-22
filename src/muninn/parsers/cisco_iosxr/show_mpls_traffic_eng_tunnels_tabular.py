"""Parse IOS-XR show mpls traffic-eng tunnels tabular."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_traffic_eng_tunnels_tabular import (
        ShowMplsTrafficEngTunnelsTabularResultWithNulls,
    )

TunnelId = Annotated[str, SchemaDoc("Tunnel ID.")]
LspRole = Annotated[str, SchemaDoc("LSP role, such as `Tail`.")]
SourceAddress = Annotated[str, SchemaDoc("Source IP address.")]
DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]
TunnelName = Annotated[str, SchemaDoc("Tunnel name.")]


class Head(TypedDict):
    """Local interface and current protection state."""

    destination: str
    source: str
    state: str
    frr: str
    path_protection: NotRequired[str]


class Remote(TypedDict):
    """Parallel state columns for LSPs sharing a displayed identity."""

    state: list[str]
    frr: list[str]


class ShowMplsTrafficEngTunnelsTabularResult(TypedDict, total=False):
    """Remote rows are grouped by role, source, destination and name."""

    heads: dict[TunnelId, Head]
    remote: dict[
        LspRole, dict[SourceAddress, dict[DestinationAddress, dict[TunnelName, Remote]]]
    ]


_ROW = re.compile(r"(.+?)\s+\d+\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?")


@register(OS.CISCO_IOSXR, "show mpls traffic-eng tunnels tabular")
class ShowMplsTrafficEngTunnelsTabularParser(
    BaseParser[
        ShowMplsTrafficEngTunnelsTabularResult,
        "ShowMplsTrafficEngTunnelsTabularResultWithNulls",
    ]
):
    """Parse local tunnel numbers and remote LSP groups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTrafficEngTunnelsTabularResult:
        """Return local tunnel numbers and remote LSP groups."""
        result: ShowMplsTrafficEngTunnelsTabularResult = {}
        for line in output.splitlines():
            match = _ROW.fullmatch(line.strip())
            if not match:
                continue
            name, dest, src, state, frr, role, prot = match.groups()
            local = re.fullmatch(r"tunnel-te(\d+)", name)
            if role == "Head" and local:
                heads = result.setdefault("heads", {})
                number = local[1]
                if number in heads:
                    msg = "Duplicate local tunnel interface"
                    raise ValueError(msg)
                head = Head(destination=dest, source=src, state=state, frr=frr)
                if prot:
                    head["path_protection"] = prot
                heads[number] = head
            else:
                group = (
                    result.setdefault("remote", {})
                    .setdefault(role, {})
                    .setdefault(src, {})
                    .setdefault(dest, {})
                )
                row = group.setdefault(name, Remote(state=[], frr=[]))
                row["state"].append(state)
                row["frr"].append(frr)
        if not result:
            msg = "No local tunnel numbers and remote LSP groups found"
            raise ValueError(msg)
        return result
