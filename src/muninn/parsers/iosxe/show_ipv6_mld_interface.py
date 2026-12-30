"""Parse IOS-XE IPv6 MLD interface state and timers."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import add_fields, fields, rows
from muninn.parsers.iosxe._routing import VRF_ARGUMENT
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_interface import (
        ShowIpv6MldInterfaceResultWithNulls,
    )


class StateLimit(TypedDict, total=False):
    """Active and maximum MLD states."""

    active: int
    maximum: int


class Interface(TypedDict, total=False):
    """Interface status, MLD settings, and membership activity."""

    status: str
    line_protocol: str
    internet_address: str
    mld: str
    version: int
    query_robustness: int
    query_interval_seconds: int
    querier_timeout_seconds: int
    max_query_response_time_seconds: int
    last_member_query_response_interval_seconds: int
    inbound_access_group: str
    state_limit: StateLimit
    joins: int
    leaves: int
    querying_router: str
    querying_router_local: bool


class ShowIpv6MldInterfaceResult(TypedDict):
    """Global MLD limits and per-interface state."""

    global_state_limit: NotRequired[StateLimit]
    interfaces: dict[InterfaceName, Interface]


_STATUS = re.compile(
    rf"({INTERFACE_NAME}) is (?P<status>[^,]+), line protocol is (?P<line_protocol>.+)"
)
_LIMIT = re.compile(
    r"(Global|Interface) State Limit : (?P<active>.+) active out of (?P<maximum>.+) max"
)
_PARAMETERS = (
    re.compile(r"Internet address is (?P<internet_address>\S+)"),
    re.compile(r"MLD is (?P<mld>.+) on interface"),
    re.compile(r"Current MLD version is (?P<version>\S+)"),
    re.compile(r"MLD query robustness value is (?P<query_robustness>\S+)"),
    re.compile(r"MLD query interval is (?P<query_interval_seconds>\S+) seconds"),
    re.compile(r"MLD querier timeout is (?P<querier_timeout_seconds>\S+) seconds"),
    re.compile(
        r"MLD max query response time is "
        r"(?P<max_query_response_time_seconds>\S+) seconds"
    ),
    re.compile(
        r"Last member query response interval is "
        r"(?P<last_member_query_response_interval_seconds>\S+) seconds"
    ),
    re.compile(r"Inbound MLD access group is: (?P<inbound_access_group>.+)"),
    re.compile(r"MLD activity: (?P<joins>\S+) joins, (?P<leaves>\S+) leaves"),
    re.compile(r"MLD querying router is (?P<querying_router>\S+)(?: \(this system\))?"),
)


def _detail(entry: dict[str, object], line: str) -> None:
    add_fields(
        entry,
        line,
        _PARAMETERS,
        "version",
        "query_robustness",
        "query_interval_seconds",
        "querier_timeout_seconds",
        "max_query_response_time_seconds",
        "last_member_query_response_interval_seconds",
        "joins",
        "leaves",
    )
    if line.startswith("MLD querying router is ") and line.endswith("(this system)"):
        entry["querying_router_local"] = True


@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 mld vrf (?P<vrf>{VRF_ARGUMENT}) interface",
    doc_template="show ipv6 mld vrf <vrf> interface",
)
@register(OS.CISCO_IOSXE, "show ipv6 mld interface")
class ShowIpv6MldInterfaceParser(
    BaseParser[ShowIpv6MldInterfaceResult, "ShowIpv6MldInterfaceResultWithNulls"]
):
    """Parse show ipv6 mld interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldInterfaceResult:
        """Keep disabled interfaces even when their parameter lines are absent."""
        result = ShowIpv6MldInterfaceResult(interfaces={})
        current = None
        for line in rows(output):
            if match := _STATUS.fullmatch(line):
                name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
                if name in result["interfaces"]:
                    raise ValueError(f"Duplicate MLD interface: {line}")
                current = fields(match)
                result["interfaces"][name] = cast(Interface, current)
            elif match := _LIMIT.fullmatch(line):
                limit = cast(StateLimit, fields(match, "active", "maximum"))
                if match[1] == "Global" and "global_state_limit" not in result:
                    result["global_state_limit"] = limit
                elif (
                    match[1] == "Interface"
                    and current is not None
                    and "state_limit" not in current
                ):
                    current["state_limit"] = limit
                else:
                    raise ValueError(f"Unexpected MLD limit: {line}")
            elif current is not None:
                _detail(current, line)
            else:
                raise ValueError(f"Unexpected MLD line: {line}")
        if not result["interfaces"]:
            raise ValueError("No MLD interfaces found")
        return result
