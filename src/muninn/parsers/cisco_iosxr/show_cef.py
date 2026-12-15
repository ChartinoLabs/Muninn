"""IOS XR CEF tables for the default VRF and all IPv4 or IPv6 VRFs."""

import re
from typing import ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


class CefPath(TypedDict):
    """Egresses for one resolved hop or action."""

    interfaces: list[str]


class CefTable(TypedDict):
    """Interfaces per next hop per prefix, separating host cache entries."""

    routes: dict[str, dict[str, CefPath]]
    adjacencies: dict[str, list[str]]


class CefVrfs(TypedDict):
    """Keep the global routing table separate from VPN tables."""

    default: CefTable
    vrfs: dict[str, CefTable]


def _table() -> CefTable:
    return {"routes": {}, "adjacencies": {}}


def _path(table: CefTable, prefix: str, text: str) -> None:
    hop, *rest = text.split(maxsplit=1)
    if hop == "recursive" and rest:
        hop, rest = rest[0], ["<recursive>"]
    if hop == prefix and rest and rest[0] != "<recursive>":
        interfaces = table["adjacencies"].setdefault(prefix, [])
    else:
        interfaces = (
            table["routes"]
            .setdefault(prefix, {})
            .setdefault(hop, {"interfaces": []})["interfaces"]
        )
    if rest and rest[0] != "default handler" and rest[0] not in interfaces:
        interfaces.append(rest[0])


def _parse(output: str) -> CefVrfs:
    result: CefVrfs = {"default": _table(), "vrfs": {}}
    table = result["default"]
    prefix = ""
    for line in output.splitlines():
        if line.startswith("VRF:"):
            vrf = line.split(":", 1)[1].strip()
            table = (
                result["default"]
                if vrf == "default"
                else result["vrfs"].setdefault(vrf, _table())
            )
            prefix = ""
        elif match := re.match(r"^([\da-fA-F:.]+/\d+)\s*(.*)$", line):
            prefix = match[1]
            if match[2]:
                _path(table, prefix, match[2])
        elif prefix and line.startswith(" ") and line.strip():
            _path(table, prefix, line.strip())
    # XR also displays a private forwarding table alongside customer VRFs.
    result["vrfs"].pop("**iid", None)
    if not any(
        t["routes"] or t["adjacencies"]
        for t in [result["default"], *result["vrfs"].values()]
    ):
        raise ValueError("No CEF entries")
    return result


@register(OS.CISCO_IOSXR, "show cef")
class ShowCefParser(BaseParser[CefTable]):
    """Parse IPv4 CEF."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> CefTable:
        """Return the default forwarding table."""
        return _parse(output)["default"]


@register(OS.CISCO_IOSXR, "show cef vrf all brief")
@register(OS.CISCO_IOSXR, "show cef vrf all ipv6 brief")
class ShowCefVrfAllBriefParser(BaseParser[CefVrfs]):
    """Parse both address families, including wrapped IPv6 paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> CefVrfs:
        """Separate overlapping prefixes by VRF."""
        return _parse(output)
