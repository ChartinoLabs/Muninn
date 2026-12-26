"""Parse IOS-XE show sdwan appqoe service-controllers output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._appqoe import PERCENT, Optimizer
from ._fields import add, is_placeholder
from ._sdwan import read_cells
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_service_controllers import (
        ShowSdwanAppqoeServiceControllersResultWithNulls,
    )

ControllerAddress = Annotated[str, SchemaDoc("Controller LAN IP address.")]


class Health(TypedDict):
    """Service health status and load."""

    status: NotRequired[str]
    load_percent: NotRequired[int]


class Controller(TypedDict):
    """Controller identity and service node address."""

    system_ip: NotRequired[str]
    site_id: NotRequired[int]
    sn_lan_ip: NotRequired[str]


class ShowSdwanAppqoeServiceControllersResult(TypedDict):
    """Service health and controllers by LAN IP address."""

    service_health_status: NotRequired[dict[Optimizer, Health]]
    service_controllers: dict[ControllerAddress, Controller]


def _health(lines: Lines) -> dict[str, Health]:
    health: dict[str, Health] = {}
    while lines.rows and not lines.next_line.startswith(
        ("Service controllers", "LAN IP")
    ):
        row = lines.expect(rf"([^:]+?)\s*:\s*([^()]*?)(?:\s*\({PERCENT}\))?")
        entry = Health()
        if row[3]:
            entry["load_percent"] = int(row[3])
        if not is_placeholder(row[2]):
            entry["status"] = row[2]
        add(health, row[1], entry, row[0])
    if not health:
        raise ValueError("Missing service health")
    return health


@register(OS.CISCO_IOSXE, "show sdwan appqoe service-controllers")
class ShowSdwanAppqoeServiceControllersParser(
    BaseParser[
        ShowSdwanAppqoeServiceControllersResult,
        "ShowSdwanAppqoeServiceControllersResultWithNulls",
    ]
):
    """Parse show sdwan appqoe service-controllers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeServiceControllersResult:
        """Read show sdwan appqoe service-controllers output."""
        lines = Lines(output, cls.command)
        result = ShowSdwanAppqoeServiceControllersResult(service_controllers={})
        if lines.take(r"Service health status\s*:"):
            result["service_health_status"] = _health(lines)
        lines.take(r"Service controllers\s*:")
        header = lines.expect(r"LAN IP\s+System IP\s+Site ID\s+SN LAN IP")
        lines.expect("-+")
        formats = {"system_ip": "ip", "site_id": "number", "sn_lan_ip": "ip"}
        while lines.rows:
            row = lines.expect(rf"({IPV4_ADDRESS})(?P<cells>(?:\s+.+)?)")
            controller = cast(Controller, read_cells(row, header[0], formats))
            add(result["service_controllers"], row[1], controller, row[0])
        if not result["service_controllers"]:
            raise ValueError("Missing service controllers")
        return result
