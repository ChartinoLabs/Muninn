"""Parse IOS-XR show controllers optics <port> fec-thresholds."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._optics import aligned_cells, parse_ports

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_optics_fec_thresholds import (
        ShowControllersOpticsFecThresholdsResultWithNulls,
    )


class Thresholds(TypedDict, total=False):
    """FEC degradation thresholds."""

    raise_threshold: float
    clear_threshold: float


class FecThresholds(TypedDict, total=False):
    """Media and host FEC limits."""

    media_fec_excess_degrade: Thresholds
    media_fec_detected_degrade: Thresholds
    host_fec_excess_degrade: Thresholds
    host_fec_detected_degrade: Thresholds


def _parse_port(rows: list[str]) -> FecThresholds:
    if rows[0] != "FEC Threshold Information" or len(rows) < 3:
        raise ValueError(f"Invalid FEC table: {rows}")
    if rows[1].split() != ["Raise", "Clear"]:
        raise ValueError(f"Invalid FEC heading: {rows[1]}")
    entry: dict[str, Thresholds] = {}
    for row in rows[2:]:
        match = re.fullmatch(r"(.+?)\s*:(\s*.+)", row)
        if not match:
            raise ValueError(f"Invalid FEC row: {row}")
        field = "_".join(match[1].lower().split())
        if field not in FecThresholds.__annotations__:
            raise ValueError(f"Invalid FEC parameter: {row}")
        check_new(entry, field, row)
        try:
            raised, cleared = aligned_cells(match[2], rows[1])
        except ValueError as exc:
            raise ValueError(f"Invalid FEC row: {row}") from exc
        limits: Thresholds = {}
        try:
            if raised and not placeholder(raised):
                limits["raise_threshold"] = float(raised)
            if cleared and not placeholder(cleared):
                limits["clear_threshold"] = float(cleared)
        except ValueError as exc:
            raise ValueError(f"Invalid FEC thresholds: {row}") from exc
        entry[field] = limits
    return cast(FecThresholds, entry)


class ShowControllersOpticsFecThresholdsResult(FecThresholds, total=False):
    """FEC thresholds for one port or grouped by port."""

    ports: dict[InterfaceName, FecThresholds]


@register(OS.CISCO_IOSXR, "show controllers optics * fec-thresholds")
@register(
    OS.CISCO_IOSXR,
    r"show controllers? optics (?P<port>\d+(?:/\d+)+) fec-thresholds",
    doc_template="show controllers optics <port> fec-thresholds",
)
class ShowControllersOpticsFecThresholdsParser(
    BaseParser[
        ShowControllersOpticsFecThresholdsResult,
        "ShowControllersOpticsFecThresholdsResultWithNulls",
    ]
):
    """Parse show controllers optics <port> fec-thresholds."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersOpticsFecThresholdsResult:
        """Read show controllers optics fec-thresholds output."""
        return cast(
            ShowControllersOpticsFecThresholdsResult, parse_ports(output, _parse_port)
        )
