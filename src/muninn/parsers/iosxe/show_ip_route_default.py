"""Parse the routing descriptor for the IOS-XE IPv4 default route."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_route_default import (
        ShowIpRouteDefaultResultWithNulls,
    )


class ShowIpRouteDefaultResult(TypedDict):
    """Route attributes and all forwarding paths, independent of their order."""

    protocol: str
    distance: int
    metric: int
    tag: NotRequired[int]
    paths: NotRequired[list[str]]


_SOURCE = re.compile(r'Known via "([^"]+)", distance (\d+), metric (\d+)')
_PATH = re.compile(
    r"^(directly connected|[\d.]+)(?:,.*?\bvia (\S+))?"
    r"(?:,.*)?$"
)


@register(OS.CISCO_IOSXE, "show ip route 0.0.0.0")
class ShowIpRouteDefaultParser(
    BaseParser[ShowIpRouteDefaultResult, "ShowIpRouteDefaultResultWithNulls"]
):
    """Parse the detailed lookup, ignoring changing path ages and selection stars."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRouteDefaultResult:
        """Read the source and paths without treating per-path tags as route tags."""
        source = _SOURCE.search(output)
        if not source:
            raise ValueError("Missing route source")
        route: ShowIpRouteDefaultResult = {
            "protocol": source[1],
            "distance": int(source[2]),
            "metric": int(source[3]),
        }
        header, marker, paths = output.partition("Routing Descriptor Blocks:")
        if marker:
            route["paths"] = []
        if tag := re.search(r"(?m)^\s*Tag (\d+)", header):
            route["tag"] = int(tag[1])
        for raw in paths.splitlines():
            if match := _PATH.fullmatch(raw.lstrip(" *\t").rstrip()):
                path = match[1]
                if match[2]:
                    path += ", via " + match[2].rstrip(",")
                route["paths"].append(path)
        return route
