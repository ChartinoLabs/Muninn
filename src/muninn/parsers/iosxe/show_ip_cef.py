"""Parse IOS-XE 'show ip cef' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE, IPV4_ADDRESS_RE, IPV4_PREFIX_RE
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_cef import CefResultWithNulls

CefNextHop = Annotated[
    str,
    SchemaDoc("Next-hop address or forwarding action, such as `drop` or `receive`."),
]


class CefResult(TypedDict):
    """Outgoing interfaces by prefix and next hop or forwarding action."""

    prefixes: dict[Prefix, dict[CefNextHop, list[str]]]


def _add_path(paths: dict[str, list[str]], row: str) -> None:
    # Padded columns allow actions containing spaces.
    fields = re.split(r"\s{2,}", row)
    if len(fields) == 1:
        words = row.split()
        if (
            IPV4_ADDRESS_RE.fullmatch(words[0])
            or INTERFACE_NAME_RE.fullmatch(words[-1])
            or words[0] == "attached"
            or words[-1].lower() in {"-", "none", "n/a"}
        ):
            fields = words
    hop, *interfaces = fields
    if (
        len(interfaces) > 1
        or (IPV4_ADDRESS_RE.match(hop) and " " in hop)
        or (not interfaces and (IPV4_ADDRESS_RE.fullmatch(hop) or hop == "attached"))
    ):
        raise ValueError(f"Invalid CEF path: {row}")
    targets = paths.setdefault(hop, [])
    if interfaces and interfaces[0].lower() not in {"-", "none", "n/a"}:
        if not INTERFACE_NAME_RE.fullmatch(interfaces[0]):
            raise ValueError(f"Invalid CEF interface: {row}")
        targets.append(canonical_interface_name(interfaces[0], os=OS.CISCO_IOSXE))


@register(OS.CISCO_IOSXE, "show ip cef")
class ShowIpCefParser(BaseParser[CefResult, "CefResultWithNulls"]):
    """Parse the IPv4 CEF forwarding table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> CefResult:
        """Collect all paths, including continuation rows."""
        prefixes: dict[str, dict[str, list[str]]] = {}
        paths = None
        for line in output.splitlines():
            fields = line.split(maxsplit=1)
            if not fields:
                continue
            if IPV4_PREFIX_RE.fullmatch(fields[0]):
                paths = prefixes.setdefault(fields[0], {})
                row = fields[1] if len(fields) == 2 else ""
            elif "/" in fields[0] and IPV4_ADDRESS_RE.fullmatch(
                fields[0].partition("/")[0]
            ):
                raise ValueError(f"Malformed CEF prefix: {line}")
            elif not IPV4_ADDRESS_RE.fullmatch(fields[0]):
                continue
            else:
                row = line.strip()
            if paths is None or not row:
                raise ValueError(f"Missing CEF prefix or next hop: {line}")
            _add_path(paths, row.strip())
        if not prefixes:
            raise ValueError("No CEF prefixes")
        return {"prefixes": prefixes}
