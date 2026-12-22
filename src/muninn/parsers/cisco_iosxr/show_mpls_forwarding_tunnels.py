"""IOS XR tunnel forwarding paths."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._forwarding import (
    PathDetails,
    add_detail,
    interface,
    unique_path,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_forwarding_tunnels import (
        ShowMplsForwardingTunnelDetailResultWithNulls,
        ShowMplsForwardingTunnelsDetailResultWithNulls,
        ShowMplsForwardingTunnelsResultWithNulls,
    )

NextHop = Annotated[str, SchemaDoc("Next-hop address.")]
TunnelName = Annotated[str, SchemaDoc("Tunnel name.")]


class Tunnel(TypedDict):
    """All egress paths for one named tunnel."""

    interfaces: dict[InterfaceName, dict[NextHop, PathDetails]]


class TunnelDetail(Tunnel, total=False):
    """Tunnel-level properties from the interface stanza."""

    forwarding_class: int
    tunnel_weight: int
    encapsulation_bytes: list[int]


_ROW = re.compile(r"^(?:(\S+)\s+|\s+)[^\s:]+\s+(\S+)\s+(\S+)\s+\d+\s*$")


def _tunnels(output: str) -> dict[TunnelName, TunnelDetail]:
    result: dict[TunnelName, TunnelDetail] = {}
    tunnel: TunnelDetail | None = None
    path: PathDetails | None = None
    for line in output.splitlines():
        if row := _ROW.match(line):
            if row[1]:
                tunnel = result.setdefault(row[1], {"interfaces": {}})
            if tunnel is not None:
                paths = tunnel["interfaces"].setdefault(interface(row[2]), {})
                path = unique_path(paths, row[3])
        elif tunnel is not None and (
            settings := re.search(r"Forwarding Class: (\d+), Weight: (\d+)", line)
        ):
            tunnel["forwarding_class"] = int(settings[1])
            tunnel["tunnel_weight"] = int(settings[2])
        elif path is not None:
            add_detail(line, path)
    if not result:
        raise ValueError("No MPLS tunnels")
    return result


@register(OS.CISCO_IOSXR, "show mpls forwarding tunnels")
class ShowMplsForwardingTunnelsParser(
    BaseParser[dict[TunnelName, Tunnel], "ShowMplsForwardingTunnelsResultWithNulls"]
):
    """Parse tunnel forwarding paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> dict[TunnelName, Tunnel]:
        """Return egresses and next hops keyed by tunnel name."""
        return {
            name: {"interfaces": entry["interfaces"]}
            for name, entry in _tunnels(output).items()
        }


@register(OS.CISCO_IOSXR, "show mpls forwarding tunnels detail")
class ShowMplsForwardingTunnelsDetailParser(
    BaseParser[
        dict[TunnelName, TunnelDetail], "ShowMplsForwardingTunnelsDetailResultWithNulls"
    ]
):
    """Parse tunnel forwarding details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> dict[TunnelName, TunnelDetail]:
        """Read both path and tunnel weights."""
        return _tunnels(output)


@register(OS.CISCO_IOSXR, r"show mpls forwarding tunnels (?P<tunnel>\d+) detail")
class ShowMplsForwardingTunnelDetailParser(
    BaseParser[
        dict[TunnelName, TunnelDetail], "ShowMplsForwardingTunnelDetailResultWithNulls"
    ]
):
    """Read the egress encapsulation sizes for a numbered tunnel."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> dict[TunnelName, TunnelDetail]:
        """Keep all distinct encapsulation sizes across parallel paths."""
        tunnels = _tunnels(output)
        if len(tunnels) != 1:
            raise ValueError("Expected a single numbered forwarding tunnel")
        sizes = {
            int(size) for size in re.findall(r"MAC/Encaps: \d+/(\d+), MTU:", output)
        }
        if sizes:
            next(iter(tunnels.values()))["encapsulation_bytes"] = sorted(sizes)
        return tunnels
