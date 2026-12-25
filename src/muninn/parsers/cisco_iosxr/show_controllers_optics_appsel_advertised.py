"""Parse IOS-XR show controllers optics <port> appsel advertised."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._cli_lines import placeholder
from ._optics import ApplicationId, applications, parse_ports

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_optics_appsel_advertised import (
        ShowControllersOpticsAppselAdvertisedResultWithNulls,
    )


class Application(TypedDict, total=False):
    """Advertised application and printed host and media descriptions."""

    host_id: str
    host_description: str
    media_id: str
    media_description: str
    standard: str
    host_supported: str
    power_consumption_w: float


class Advertised(TypedDict, total=False):
    """Application codes indexed by App-ID."""

    applications: dict[ApplicationId, Application]


def _power(value: str, row: str) -> float:
    try:
        return float(value)
    except ValueError as exc:
        raise ValueError(f"Invalid application power: {row}") from exc


def _parse_port(rows: list[str]) -> Advertised:
    header = "App-ID|Host-ID|Media-ID|Standard|Host|Power|"
    subheader = "||||Supported|Consumption(W)|"
    entries: dict[str, Application] = {}
    for key, cells, row in applications(rows, header, subheader):
        host, media, standard, supported, power = cells
        entry: Application = {}
        for prefix, cell in (("host", host), ("media", media)):
            if not cell or placeholder(cell):
                continue
            match = re.fullmatch(r"(\S+)(?:\s+(.+))?", cell)
            if not match or not (match[1].isdigit() or placeholder(match[1])):
                raise ValueError(f"Invalid application code: {row}")
            fields = cast(dict[str, object], entry)
            if not placeholder(match[1]):
                fields[f"{prefix}_id"] = match[1]
            if match[2] and not placeholder(match[2]):
                fields[f"{prefix}_description"] = match[2]
        if standard and not placeholder(standard):
            entry["standard"] = standard
        if supported and not placeholder(supported):
            entry["host_supported"] = supported
        if power and not placeholder(power):
            entry["power_consumption_w"] = _power(power, row)
        entries[key] = entry
    return {"applications": entries}


class ShowControllersOpticsAppselAdvertisedResult(Advertised, total=False):
    """Advertised applications for one port or grouped by port."""

    ports: dict[InterfaceName, Advertised]


@register(OS.CISCO_IOSXR, "sh controllers optics * appsel advertised")
@register(OS.CISCO_IOSXR, "show controllers optics * appsel advertised")
@register(
    OS.CISCO_IOSXR,
    r"sh(?:ow)? controllers optics (?P<port>\d+(?:/\d+)+) appsel advertised",
    doc_template="show controllers optics <port> appsel advertised",
)
class ShowControllersOpticsAppselAdvertisedParser(
    BaseParser[
        ShowControllersOpticsAppselAdvertisedResult,
        "ShowControllersOpticsAppselAdvertisedResultWithNulls",
    ]
):
    """Parse show controllers optics <port> appsel advertised."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersOpticsAppselAdvertisedResult:
        """Read show controllers optics appsel advertised output."""
        return cast(
            ShowControllersOpticsAppselAdvertisedResult,
            parse_ports(output, _parse_port),
        )
