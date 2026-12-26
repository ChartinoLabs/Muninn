"""Parse IOS-XE show pdm steering service output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import CELL, cli_lines, counter_value, is_placeholder, named_blocks
from ._pdm_steering import ServiceName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_pdm_steering_service import (
        ShowPdmSteeringServiceResultWithNulls,
    )


class SteeringService(TypedDict, total=False):
    """Steering service configuration."""

    mode: str
    address: str
    selector: int
    vnid: int


class ShowPdmSteeringServiceResult(TypedDict):
    """Configured steering services by name."""

    services: dict[ServiceName, SteeringService]


_SERVICE = re.compile(r"Steering Service\s+(\S+)")
_ROW = re.compile(
    rf"mode\s+({CELL})\s+address\s+({CELL})\s+selector\s+({CELL})\s+vnid\s+({CELL})"
)


def _service(rows: list[str]) -> SteeringService:
    if len(rows) != 1 or not (match := _ROW.fullmatch(rows[0])):
        raise ValueError(f"Invalid steering service: {rows}")
    service = SteeringService()
    if not is_placeholder(match[1]):
        service["mode"] = match[1]
    if not is_placeholder(match[2]):
        service["address"] = match[2]
    if (selector := counter_value(match[3], rows[0])) is not None:
        service["selector"] = selector
    if (vnid := counter_value(match[4], rows[0])) is not None:
        service["vnid"] = vnid
    return service


@register(OS.CISCO_IOSXE, "show pdm steering service")
class ShowPdmSteeringServiceParser(
    BaseParser[ShowPdmSteeringServiceResult, "ShowPdmSteeringServiceResultWithNulls"]
):
    """Parse show pdm steering service."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPdmSteeringServiceResult:
        """Read the CLI output."""
        services = named_blocks(cli_lines(output), _SERVICE)
        return {"services": {name: _service(rows) for name, rows in services.items()}}
