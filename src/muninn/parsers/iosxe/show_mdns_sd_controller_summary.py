"""Parse IOS-XE show mdns-sd controller summary output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, named_blocks
from muninn.parsers.iosxe._mdns_sd import labeled_fields
from muninn.parsers.iosxe._multicast import unset
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_controller_summary import (
        ShowMdnsSdControllerSummaryResultWithNulls,
    )


ControllerName = Annotated[str, SchemaDoc("mDNS controller name.")]


class Controller(TypedDict, total=False):
    """Connection status and service settings."""

    controller_ip: str
    state: str
    port: int
    interface: str
    filter_list: str
    dead_time: str
    service_buffer: str


class ShowMdnsSdControllerSummaryResult(TypedDict):
    """Controller summaries by name."""

    controllers: dict[ControllerName, Controller]


_LABELS = {
    "Controller IP": "controller_ip",
    "State": "state",
    "Port": "port",
    "Interface": "interface",
    "Filter List": "filter_list",
    "Dead Time": "dead_time",
    "Service Buffer": "service_buffer",
}


@register(OS.CISCO_IOSXE, "show mdns-sd controller summary")
class ShowMdnsSdControllerSummaryParser(
    BaseParser[
        ShowMdnsSdControllerSummaryResult, "ShowMdnsSdControllerSummaryResultWithNulls"
    ]
):
    """Parse show mdns-sd controller summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdControllerSummaryResult:
        """Read each named controller and its reported fields."""
        lines = cli_lines(output)
        if not lines or lines[0] != "Controller Summary":
            raise ValueError(f"Expected controller summary: {lines[:1]}")
        rows = [line for line in lines[1:] if not re.fullmatch("=+", line)]
        controllers: dict[str, Controller] = {}
        for name, body in named_blocks(
            rows, re.compile(r"Controller Name\s*:\s*(.+)")
        ).items():
            fields = labeled_fields(body, _LABELS, {"port"})
            if "interface" in fields:
                fields["interface"] = canonical_interface_name(
                    str(fields["interface"]), os=OS.CISCO_IOSXE
                )
            if unset(name) or not fields:
                raise ValueError(
                    f"Invalid controller summary: Controller Name : {name}"
                )
            controllers[name] = cast(Controller, fields)
        return {"controllers": controllers}
