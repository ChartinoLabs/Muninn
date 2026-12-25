"""Parse IOS-XE show l2vpn service all."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._l2vpn import insert, interface, match_columns, table
from ._mpls import NUMBER, PLACEHOLDER, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_service_all import (
        ShowL2vpnServiceAllResultWithNulls,
    )


ServiceName = Annotated[str, SchemaDoc("L2VPN service name.")]


class Member(TypedDict):
    """One interface in an L2VPN service."""

    group: NotRequired[str]
    encapsulation: NotRequired[str]
    priority: NotRequired[int]
    state: NotRequired[str]
    xc_state: NotRequired[str]


class Service(TypedDict):
    """A service may be incomplete and have no members."""

    type: NotRequired[str]
    state: NotRequired[str]
    description: NotRequired[str]
    interfaces: NotRequired[dict[InterfaceName, Member]]


class ShowL2vpnServiceAllResult(TypedDict):
    """L2VPN services by name."""

    services: dict[ServiceName, Service]


_HEADER = r"Interface\s+Group\s+Encapsulation\s+Prio\s+St\s+XC St"
_SERVICE = re.compile(r"(\S+) name: (.+), State: (.+)")
_MEMBER = re.compile(
    rf"({INTERFACE_NAME})\s+(?:(\S+)\s+)?"
    rf"(\S+\([^)]+\)|{PLACEHOLDER})\s+{NUMBER}\s+(\S+)\s+(\S+)"
)


def _member(service: Service, line: str, starts: list[int]) -> None:
    match = match_columns(_MEMBER, line, starts)
    name, group, encap, priority, state, xc_state = match.groups()
    # Only an attachment circuit repeats the interface before the colon.
    if encap.startswith(name + ":"):
        encap = interface(name) + encap[len(name) :]
    member = Member()
    if has_value(encap):
        member["encapsulation"] = encap
    elif not priority and not has_value(state) and not has_value(xc_state):
        raise ValueError(f"Incomplete service member: {line}")
    if group and has_value(group):
        member["group"] = group
    if priority:
        member["priority"] = int(priority)
    if has_value(state):
        member["state"] = state
    if has_value(xc_state):
        member["xc_state"] = xc_state
    insert(service.setdefault("interfaces", {}), interface(name), member, line)


@register(OS.CISCO_IOSXE, "show l2vpn service all")
class ShowL2vpnServiceAllParser(
    BaseParser[ShowL2vpnServiceAllResult, "ShowL2vpnServiceAllResultWithNulls"]
):
    """Parse show l2vpn service all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnServiceAllResult:
        """Read show l2vpn service all output."""
        services: dict[str, Service] = {}
        current = None
        for line, starts in table(output, _HEADER):
            if match := _SERVICE.fullmatch(line):
                current = Service()
                if has_value(match[1]):
                    current["type"] = match[1]
                if has_value(match[3]):
                    current["state"] = match[3]
                insert(services, match[2], current, line)
            elif current is None:
                raise ValueError(f"Missing service name: {line}")
            elif line.startswith("Description:"):
                description = line.removeprefix("Description:").strip()
                if "description" in current:
                    raise ValueError(f"Duplicate description: {line}")
                if has_value(description):
                    current["description"] = description
            else:
                _member(current, line, starts)
        if not services:
            raise ValueError("No L2VPN services")
        return ShowL2vpnServiceAllResult(services=services)
