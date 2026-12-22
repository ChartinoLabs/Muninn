"""Parse IOS-XR `show mld groups detail`."""

import re
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._multicast import blocks, interface, labels, present, unfold

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mld_groups_detail import ResultWithNulls

SourceAddress = Annotated[str, SchemaDoc("Source IP address.")]
GroupAddress = Annotated[str, SchemaDoc("Multicast group address.")]


class Source(TypedDict, total=False):
    """Source forwarding information."""

    uptime: str
    expires: str
    forward: str
    flags: list[str]


class Group(TypedDict, total=False):
    """Membership for one IPv6 group."""

    uptime: str
    router_mode: str
    expires: str
    host_mode: str
    last_reporter: str
    suppress: int
    sources: dict[SourceAddress, Source]


class Result(TypedDict):
    """Groups by interface."""

    interfaces: dict[InterfaceName, dict[GroupAddress, Group]]


def _sources(lines: list[str]) -> dict[str, Source]:
    sources: dict[str, Source] = {}
    for line in lines:
        token = line.split()[0]
        if ":" not in token:
            continue
        try:
            IPv6Address(token)
        except ValueError:
            continue
        address, uptime, expires, forward, flags = line.split(maxsplit=4)
        if address in sources:
            raise ValueError(line)
        source: Source = {}
        if present(uptime):
            source["uptime"] = uptime
        if present(expires):
            source["expires"] = expires
        if present(forward):
            source["forward"] = forward
        if present(flags):
            source["flags"] = flags.split()
        if not source:
            raise ValueError(line)
        sources[address] = source
    return sources


def _group(lines: list[str], fields: dict[str, str]) -> Group:
    group: Group = {}
    if "Uptime" in fields:
        group["uptime"] = fields["Uptime"]
    if "Router mode" in fields:
        mode, sep, expires = fields["Router mode"].partition(" (Expires: ")
        if present(mode):
            group["router_mode"] = mode
        if sep and present(expires.removesuffix(")")):
            group["expires"] = expires.removesuffix(")")
    if "Host mode" in fields:
        group["host_mode"] = fields["Host mode"]
    if "Last reporter" in fields:
        group["last_reporter"] = fields["Last reporter"]
    if "Suppress" in fields:
        group["suppress"] = int(fields["Suppress"])
    sources = _sources(lines)
    if sources or "Group source list:" in lines or "Source list is empty" in lines:
        group["sources"] = sources
    if not group:
        raise ValueError("Empty MLD group")
    return group


@register(
    OS.CISCO_IOSXR,
    r"show mld(?: vrf (?P<vrf_name>\S+))? groups(?: (?P<group>[\da-fA-F:]+))? detail",
    doc_template="show mld [vrf <vrf-name>] groups [<group>] detail",
)
class ShowMldGroupsDetailParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show mld groups detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract mld groups detail data."""
        interfaces: dict[str, dict[str, Group]] = {}
        # A long address can occupy the first line of a source row.
        output = re.sub(
            r"(?m)^([ \t]*[\da-fA-F]*:[\da-fA-F]*:[\da-fA-F:.]*)"
            r"[ \t]*\r?\n[ \t]+(?=[\w-]+[:\s])",
            r"\1 ",
            output,
        )
        rows = unfold(output, r"^[\da-fA-F]*:[\da-fA-F]*:", r"[\w-]+(?:\s+[\w-]+)*")
        for match, lines in blocks(rows, r"Interface:\s+(\S+)", "Interface:"):
            groups = interfaces.setdefault(interface(match[1]), {})
            for group, details in blocks(lines, r"Group:\s+(\S+)", "Group:"):
                if not present(group[1]) or group[1] in groups:
                    raise ValueError("Missing or duplicate MLD group")
                groups[group[1]] = _group(details, labels(details))
        return {"interfaces": interfaces}
