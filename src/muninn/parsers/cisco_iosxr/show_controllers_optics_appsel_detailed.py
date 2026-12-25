"""Parse IOS-XR show controllers optics <port> appsel detailed."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._cli_lines import placeholder
from ._optics import ApplicationId, applications, parse_ports

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_optics_appsel_detailed import (
        ShowControllersOpticsAppselDetailedResultWithNulls,
    )


class Application(TypedDict, total=False):
    """Host and media lanes for an application."""

    host_id: str
    media_id: str
    host_lane_count: int
    media_lane_count: int
    host_lane_assign: str
    media_lane_assign: str
    host_supported: str


class Detailed(TypedDict, total=False):
    """Application codes indexed by App-ID."""

    applications: dict[ApplicationId, Application]


def _parse_port(rows: list[str]) -> Detailed:
    header = "App-ID|Host-ID|Media-ID|HostLane|MediaLane|HostLane|MediaLane|Host|"
    subheader = "|||Count|Count|Assign|Assign|Supported|"
    entries: dict[str, Application] = {}
    columns = (
        "host_id",
        "media_id",
        "host_lane_count",
        "media_lane_count",
        "host_lane_assign",
        "media_lane_assign",
        "host_supported",
    )
    for key, cells, row in applications(rows, header, subheader):
        entry: dict[str, str | int] = {}
        for field, value in zip(columns, cells, strict=True):
            if not value or placeholder(value):
                continue
            if field.endswith(("_count", "_id")) and not value.isdigit():
                raise ValueError(f"Invalid application: {row}")
            entry[field] = int(value) if field.endswith("_count") else value
        entries[key] = cast(Application, entry)
    return {"applications": entries}


class ShowControllersOpticsAppselDetailedResult(Detailed, total=False):
    """Lane details for one port or grouped by port."""

    ports: dict[InterfaceName, Detailed]


@register(OS.CISCO_IOSXR, "sh controllers optics * appsel detailed")
@register(OS.CISCO_IOSXR, "show controllers optics * appsel detailed")
@register(
    OS.CISCO_IOSXR,
    r"sh(?:ow)? controllers optics (?P<port>\d+(?:/\d+)+) appsel detailed",
    doc_template="show controllers optics <port> appsel detailed",
)
class ShowControllersOpticsAppselDetailedParser(
    BaseParser[
        ShowControllersOpticsAppselDetailedResult,
        "ShowControllersOpticsAppselDetailedResultWithNulls",
    ]
):
    """Parse show controllers optics <port> appsel detailed."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersOpticsAppselDetailedResult:
        """Read show controllers optics appsel detailed output."""
        return cast(
            ShowControllersOpticsAppselDetailedResult, parse_ports(output, _parse_port)
        )
