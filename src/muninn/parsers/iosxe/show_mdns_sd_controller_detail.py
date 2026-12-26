"""Parse IOS-XE show mdns-sd controller detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines, named_blocks
from muninn.parsers.iosxe._multicast import CELL, read_fields as read_line, unset
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_controller_detail import (
        ShowMdnsSdControllerDetailResultWithNulls,
    )


ControllerName = Annotated[str, SchemaDoc("mDNS controller name.")]


class ServiceAnnouncement(TypedDict, total=False):
    """Service announcement filter, timers, and counts."""

    filter: str
    count: int
    delay_timer_seconds: int
    pending_announcement: int
    pending_withdraw: int
    total_export_count: int
    next_export_in: str


class ServiceQuery(TypedDict, total=False):
    """Query suppression, timers, and counts."""

    query_suppression: str
    query_count: int
    query_delay_timer_seconds: int
    pending: int
    total_query_count: int
    next_query_in: str


class ServiceEnumeration(TypedDict, total=False):
    """Enumeration requests and responses."""

    request_count: int
    last_requested: str
    response_count: int
    last_responded: str


class Controller(TypedDict, total=False):
    """Connection and service details for one controller."""

    ip: str
    destination_port: int
    source_port: int
    state: str
    source_interface: str
    md5: str
    hello_timer_seconds: int
    dead_timer_seconds: int
    next_hello: str
    uptime: str
    up_since: str
    service_buffer: str
    service_announcement: ServiceAnnouncement
    service_query: ServiceQuery
    service_enumeration: ServiceEnumeration


class ShowMdnsSdControllerDetailResult(TypedDict):
    """Controller details by name."""

    controllers: dict[ControllerName, Controller]


_CONNECTION = (
    r"IP\s*:\s*(?P<ip>[^,]*),\s*Dest Port\s*:\s*(?P<destination_port>[^,]*),"
    r"\s*Src Port\s*:\s*(?P<source_port>[^,]*),\s*State\s*:\s*(?P<state>.*)",
    r"Source Interface\s*:\s*(?P<source_interface>[^,]*),\s*MD5 (?P<md5>.+)",
    rf"Hello Timer (?P<hello_timer_seconds>{CELL})(?: sec)?,\s*"
    rf"Dead Timer (?P<dead_timer_seconds>{CELL})(?: sec)?,"
    r"\s*Next Hello (?P<next_hello>.+)",
    rf"Uptime (?P<uptime>{CELL})(?: \((?P<up_since>.+)\))?",
    r"Service Buffer\s*:\s*(?P<service_buffer>.*)",
)
_SERVICES = {
    "Service Announcement": (
        r"Filter\s*:\s*(?P<filter>.*)",
        rf"Count (?P<count>{CELL}),"
        rf"\s*Delay Timer (?P<delay_timer_seconds>{CELL})(?: sec)?,"
        rf"\s*Pending Announcement (?P<pending_announcement>{CELL}),"
        rf"\s*Pending Withdraw (?P<pending_withdraw>{CELL})",
        rf"Total Export Count (?P<total_export_count>{CELL}),"
        r"\s*Next Export in (?P<next_export_in>.+)",
    ),
    "Service Query": (
        r"Query Suppression (?P<query_suppression>.+)",
        rf"Query Count (?P<query_count>{CELL}),\s*"
        rf"Query Delay Timer (?P<query_delay_timer_seconds>{CELL})(?: sec)?,"
        rf"\s*Pending (?P<pending>{CELL})",
        rf"Total Query Count (?P<total_query_count>{CELL}),"
        r"\s*Next Query in (?P<next_query_in>.+)",
    ),
    "Service Enumeration": (
        rf"Request Count (?P<request_count>{CELL}),"
        r"\s*Last Requested\s*:\s*(?P<last_requested>.*)",
        rf"Response Count (?P<response_count>{CELL}),"
        r"\s*Last Responded\s*:\s*(?P<last_responded>.*)",
    ),
}
_NUMERIC = {
    "destination_port",
    "source_port",
    "hello_timer_seconds",
    "dead_timer_seconds",
    "count",
    "delay_timer_seconds",
    "pending_announcement",
    "pending_withdraw",
    "total_export_count",
    "query_count",
    "query_delay_timer_seconds",
    "pending",
    "total_query_count",
    "request_count",
    "response_count",
}


def _controller(lines: list[str]) -> Controller:
    fields: dict[str, object] = {}
    section = fields
    patterns = list(_CONNECTION)
    for line in lines:
        if match := re.fullmatch(
            r"(Service (?:Announcement|Query|Enumeration))\s*:", line
        ):
            section = {}
            add(fields, match[1].lower().replace(" ", "_"), section, line)
            patterns = list(_SERVICES[match[1]])
        else:
            # Each line format can appear once, even if every value is unset.
            pattern = next((p for p in patterns if re.fullmatch(p, line)), None)
            if pattern is None:
                raise ValueError(f"Invalid or duplicate controller field: {line}")
            patterns.remove(pattern)
            read_line(section, line, (pattern,), _NUMERIC)
    if "source_interface" in fields:
        fields["source_interface"] = canonical_interface_name(
            str(fields["source_interface"]), os=OS.CISCO_IOSXE
        )
    return cast(Controller, fields)


@register(OS.CISCO_IOSXE, "show mdns-sd controller detail")
class ShowMdnsSdControllerDetailParser(
    BaseParser[
        ShowMdnsSdControllerDetailResult, "ShowMdnsSdControllerDetailResultWithNulls"
    ]
):
    """Parse show mdns-sd controller detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdControllerDetailResult:
        """Read controller blocks with optional service sections."""
        controllers: dict[str, Controller] = {}
        for name, body in named_blocks(
            cli_lines(output), re.compile(r"Controller\s*:\s*(.+)")
        ).items():
            if unset(name) or not body:
                raise ValueError(f"Invalid controller: Controller : {name}")
            controllers[name] = _controller(body)
        return {"controllers": controllers}
