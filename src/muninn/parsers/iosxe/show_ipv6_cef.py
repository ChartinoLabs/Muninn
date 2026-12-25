"""Parse IOS-XE IPv6 CEF entries."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import has_value
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_cef import ShowIpv6CefResultWithNulls


class CefPath(TypedDict):
    """One forwarding action, with any label stack in printed order."""

    action: str
    next_hop: NotRequired[str]
    interface: NotRequired[str]
    labels: NotRequired[list[str]]


class ShowIpv6CefResult(TypedDict):
    """Forwarding paths by IPv6 prefix."""

    prefixes: dict[Prefix, list[CefPath]]


_ADDRESS = r"[\da-fA-F]*:[\da-fA-F:]+"


def _path(line: str) -> CefPath:
    if m := re.fullmatch(
        rf"nexthop ({_ADDRESS}|{IPV4_ADDRESS})(?: ({INTERFACE_NAME}))?"
        r"(?: label (\S+(?: \S+)*))?",
        line,
    ):
        path: CefPath = {
            "action": "nexthop",
            "next_hop": m[1],
        }
        if m[2]:
            path["interface"] = canonical_interface_name(m[2], os=OS.CISCO_IOSXE)
        if has_value(m[3]):
            path["labels"] = m[3].split()
        return path
    if m := re.fullmatch(rf"(\S+) (?:to|for) ({INTERFACE_NAME})", line):
        return {
            "action": m[1],
            "interface": canonical_interface_name(m[2], os=OS.CISCO_IOSXE),
        }
    if re.fullmatch(r"no route|[A-Za-z][\w-]*", line):
        return {"action": line}
    raise ValueError(f"Malformed IPv6 CEF path: {line}")


@register(OS.CISCO_IOSXE, "show ipv6 cef")
class ShowIpv6CefParser(BaseParser[ShowIpv6CefResult, "ShowIpv6CefResultWithNulls"]):
    """Parse IOS-XE IPv6 CEF entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6CefResult:
        """Read all paths under each returned prefix."""
        lines = Lines(command_body(output, cls.command))
        prefixes: dict[str, list[CefPath]] = {}
        while lines.rows:
            prefix = lines.expect(rf"{_ADDRESS}/\d+")[0]
            if prefix in prefixes:
                raise ValueError(f"Duplicate CEF prefix: {prefix}")
            paths: list[CefPath] = []
            while lines.rows and not re.fullmatch(rf"{_ADDRESS}/\d+", lines.next_line):
                line = lines.rows.popleft()
                path = _path(line)
                if paths and ("next_hop" not in path or "next_hop" not in paths[0]):
                    raise ValueError(f"Unexpected path for {prefix}: {line}")
                if path in paths:
                    raise ValueError(f"Duplicate path for {prefix}: {line}")
                paths.append(path)
            if not paths:
                raise ValueError(f"Missing path for {prefix}")
            prefixes[prefix] = paths
        if not prefixes:
            raise ValueError("No IPv6 CEF prefixes")
        return {"prefixes": prefixes}
