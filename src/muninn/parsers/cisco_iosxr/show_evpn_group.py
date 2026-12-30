"""Parse IOS-XR show evpn group."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.parsers.cisco_iosxr._l2_lines import l2_lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_group import ResultWithNulls


GroupId = Annotated[str, SchemaDoc("EVPN group ID.")]


class Member(TypedDict):
    """Group member and its reported state."""

    state: NotRequired[str]


class Group(TypedDict):
    """EVPN group state and member interfaces."""

    state: NotRequired[str]
    core_interfaces: NotRequired[dict[InterfaceName, Member]]
    access_interfaces: NotRequired[dict[InterfaceName, Member]]


class Result(TypedDict):
    """Groups keyed by their printed ID."""

    groups: dict[GroupId, Group]


def _interfaces(lines: Lines) -> dict[str, Member]:
    members: dict[str, Member] = {}
    while row := lines.take(rf"({INTERFACE_NAME}):(?:\s+(.+))?"):
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXR)
        check_new(members, name, row[0])
        member = Member()
        if row[2] and not placeholder(row[2]):
            member["state"] = row[2]
        members[name] = member
    return members


@register(OS.CISCO_IOSXR, "show evpn group")
class ShowEvpnGroupParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse IOS-XR show evpn group."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Collect member states separately for core and access interfaces."""
        lines = l2_lines(output)
        result = Result(groups={})
        while header := lines.take(r"EVPN Group:\s+(\d+)"):
            check_new(result["groups"], header[1], header[0])
            group = Group()
            if (state := lines.take(r"state:\s+(.+)")) and not placeholder(state[1]):
                group["state"] = state[1]
            if lines.take("Core Interfaces:"):
                group["core_interfaces"] = _interfaces(lines)
            if lines.take("Access Interfaces:") and not lines.take(
                r"No access interfaces\."
            ):
                group["access_interfaces"] = _interfaces(lines)
            result["groups"][header[1]] = group
        if lines.line or not result["groups"]:
            raise ValueError(lines.line or "Missing EVPN group")
        return result
