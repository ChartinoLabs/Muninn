"""Parse IOS-XR show controllers optics <port> db."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._optics import parse_ports

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_optics_db import (
        ShowControllersOpticsDbResultWithNulls,
    )


class PortState(TypedDict, total=False):
    """Optical controller states."""

    transport_admin_state: str
    controller_state: str


def _parse_port(rows: list[str]) -> PortState:
    entry: PortState = {}
    for row in rows:
        match = re.fullmatch(r"(Transport Admin State|Controller State):\s*(.+)", row)
        if not match:
            raise ValueError(f"Invalid optics state: {row}")
        field = match[1].lower().replace(" ", "_")
        check_new(entry, field, row)
        if not placeholder(match[2]):
            cast(dict[str, str], entry)[field] = match[2]
    return entry


class ShowControllersOpticsDbResult(PortState, total=False):
    """Controller states for one port or grouped by port."""

    ports: dict[InterfaceName, PortState]


@register(OS.CISCO_IOSXR, "show controllers optics * db")
@register(
    OS.CISCO_IOSXR,
    r"show controllers? optics (?P<port>\d+(?:/\d+)+) db",
    doc_template="show controllers optics <port> db",
)
class ShowControllersOpticsDbParser(
    BaseParser[ShowControllersOpticsDbResult, "ShowControllersOpticsDbResultWithNulls"]
):
    """Parse show controllers optics <port> db."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersOpticsDbResult:
        """Read show controllers optics db output."""
        return cast(ShowControllersOpticsDbResult, parse_ports(output, _parse_port))
