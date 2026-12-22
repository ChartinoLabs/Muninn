"""IOS XR CEF tables for the default VRF and all IPv4 or IPv6 VRFs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_cef import CefTableWithNulls, CefVrfsWithNulls

CefHop = Annotated[
    str, SchemaDoc("Next-hop prefix or forwarding action, such as `drop` or `receive`.")
]


class CefPath(TypedDict):
    """Egresses for one resolved hop or action."""

    interfaces: NotRequired[list[str]]


class CefTable(TypedDict):
    """Interfaces per next hop per prefix, separating host cache entries."""

    routes: dict[Prefix, dict[CefHop, CefPath]]
    adjacencies: NotRequired[dict[Prefix, list[str]]]


class CefVrfs(TypedDict):
    """Keep the global routing table separate from VPN tables."""

    default: NotRequired[CefTable]
    vrfs: NotRequired[dict[VrfName, CefTable]]


def _table() -> CefTable:
    return {"routes": {}}


def _path(table: CefTable, prefix: str, text: str) -> None:
    hop, *rest = text.split(maxsplit=1)
    if hop == "recursive" and rest:
        hop, rest = rest[0], ["<recursive>"]
    if hop == prefix and rest and rest[0] != "<recursive>":
        interfaces = table.setdefault("adjacencies", {}).setdefault(prefix, [])
    else:
        path = table["routes"].setdefault(prefix, {}).setdefault(hop, {})
        if not rest:
            return
        # The default handler explicitly resolves without an egress interface.
        interfaces = path.setdefault("interfaces", [])
    if rest[0] != "default handler" and rest[0] not in interfaces:
        interfaces.append(rest[0])


def _parse(output: str) -> CefVrfs:
    result: CefVrfs = {}
    default = table = _table()
    vrfs: dict[str, CefTable] = {}
    prefix = ""
    for line in output.splitlines():
        if line.startswith("VRF:"):
            vrf = line.split(":", 1)[1].strip()
            if vrf == "default":
                table = result["default"] = default
            else:
                table = vrfs.setdefault(vrf, _table())
            prefix = ""
        elif match := re.match(r"^([\da-fA-F:.]+/\d+)\s*(.*)$", line):
            prefix = match[1]
            if match[2]:
                _path(table, prefix, match[2])
        elif prefix and line.startswith(" ") and line.strip():
            _path(table, prefix, line.strip())
    # XR also displays a private forwarding table alongside customer VRFs.
    vrfs.pop("**iid", None)
    if vrfs:
        result["vrfs"] = vrfs
    if default["routes"] or "adjacencies" in default:
        result["default"] = default
    elif not any(t["routes"] or "adjacencies" in t for t in vrfs.values()):
        raise ValueError("No CEF entries")
    return result


@register(OS.CISCO_IOSXR, "show cef")
class ShowCefParser(BaseParser[CefTable, "CefTableWithNulls"]):
    """Parse IPv4 CEF."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> CefTable:
        """Return the default forwarding table."""
        return _parse(output).get("default", _table())


@register(OS.CISCO_IOSXR, "show cef vrf all brief")
@register(OS.CISCO_IOSXR, "show cef vrf all ipv6 brief")
class ShowCefVrfAllBriefParser(BaseParser[CefVrfs, "CefVrfsWithNulls"]):
    """Parse both address families, including wrapped IPv6 paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> CefVrfs:
        """Separate overlapping prefixes by VRF."""
        return _parse(output)
