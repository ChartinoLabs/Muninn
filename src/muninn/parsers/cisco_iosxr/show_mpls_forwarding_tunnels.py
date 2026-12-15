"""IOS XR tunnel forwarding paths."""

import re
from typing import ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._forwarding import (
    PathDetails,
    add_detail,
    interface,
    unique_path,
)
from muninn.registry import register
from muninn.tags import ParserTag


class Tunnel(TypedDict):
    """All egress paths for one named tunnel."""

    interfaces: dict[str, dict[str, PathDetails]]


class TunnelDetail(Tunnel, total=False):
    """Tunnel-level properties from the interface stanza."""

    forwarding_class: int
    tunnel_weight: int


_ROW = re.compile(r"^(?:(\S+)\s+|\s+)[^\s:]+\s+(\S+)\s+(\S+)\s+\d+\s*$")


def _tunnels(output: str) -> dict[str, TunnelDetail]:
    result: dict[str, TunnelDetail] = {}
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
class ShowMplsForwardingTunnelsParser(BaseParser[dict[str, Tunnel]]):
    """Parse tunnel forwarding paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> dict[str, Tunnel]:
        """Return egresses and next hops keyed by tunnel name."""
        return {
            name: {"interfaces": entry["interfaces"]}
            for name, entry in _tunnels(output).items()
        }


@register(OS.CISCO_IOSXR, "show mpls forwarding tunnels detail")
class ShowMplsForwardingTunnelsDetailParser(BaseParser[dict[str, TunnelDetail]]):
    """Parse tunnel forwarding details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> dict[str, TunnelDetail]:
        """Read both path and tunnel weights."""
        return _tunnels(output)
