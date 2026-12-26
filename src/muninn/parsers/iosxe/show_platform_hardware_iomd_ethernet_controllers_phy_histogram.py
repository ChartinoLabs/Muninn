"""Parse IOS-XE PHY eye measurements."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._security import PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_iomd_ethernet_controllers_phy_histogram import (  # noqa: E501
        ShowIomdPhyHistogramResultWithNulls,
    )

Mode = Annotated[str, SchemaDoc("Signaling rate and modulation.")]
Side = Annotated[str, SchemaDoc("PHY side.")]
MdioPort = Annotated[str, SchemaDoc("MDIO port.")]
LaneOffset = Annotated[str, SchemaDoc("Lane offset.")]


class EyeHeight(TypedDict):
    """Eye height register and selected bit field."""

    register_value: str
    bits: str
    value: str


class Measurement(TypedDict):
    """Eye measurements for one PHY lane."""

    inner_eye_height: EyeHeight
    outer_eye_height: EyeHeight
    eye_ratio: NotRequired[float]
    status: NotRequired[str]


class ShowIomdPhyHistogramResult(TypedDict):
    """Port identifiers, acceptance criteria, and per-lane readings."""

    port: str
    phy_port: str
    ctrl: str
    commands: list[str]
    good_eye_ratio_metric: dict[Mode, str]
    sides: dict[Side, dict[MdioPort, dict[LaneOffset, Measurement]]]


_HEIGHT = r"(0x[\da-fA-F]+),\s*\[(\d+:\d+)\]\s+(0x[\da-fA-F]+),\s*"
_LANE = (
    r"side:(\S+)\s+mdioPort:(\d+)\s+laneOffset:(\d+)\s+"
    rf"InnerEyeHeight\s+{_HEIGHT}OuterEyeHeight\s+{_HEIGHT}"
    rf"eyeratio\s+(?:(\d+(?:\.\d+)?)|{PLACEHOLDER}),\s+Status:\s*(?:{PLACEHOLDER}|(\S+))"
)


def _measurement(result: ShowIomdPhyHistogramResult, row: re.Match[str]) -> None:
    lanes = result["sides"].setdefault(row[1], {}).setdefault(row[2], {})
    entry = Measurement(
        inner_eye_height=EyeHeight(register_value=row[4], bits=row[5], value=row[6]),
        outer_eye_height=EyeHeight(register_value=row[7], bits=row[8], value=row[9]),
    )
    if row[10]:
        entry["eye_ratio"] = float(row[10])
    if row[11]:
        entry["status"] = row[11]
    add(lanes, row[3], entry, row[0])


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware iomd (?P<iomd>\S+) ethernet_controllers "
    r"phy (?P<phy>\S+) histogram",
    doc_template=(
        "show platform hardware iomd <iomd> ethernet_controllers phy <phy> histogram"
    ),
)
class ShowIomdPhyHistogramParser(
    BaseParser[ShowIomdPhyHistogramResult, "ShowIomdPhyHistogramResultWithNulls"]
):
    """Parse PHY eye measurements."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIomdPhyHistogramResult:
        """Read PHY eye measurements."""
        lines = Lines.from_rows(cli_lines(output))
        port = lines.expect(r"\*+ Port = (\d+), Phy_port = (\d+), Ctrl = (\d+) \*+")
        command = r"Executing Command - \[(.+)\]"
        result = ShowIomdPhyHistogramResult(
            port=port[1],
            phy_port=port[2],
            ctrl=port[3],
            commands=[lines.expect(command)[1]],
            good_eye_ratio_metric={},
            sides={},
        )
        lines.expect("Good Eye Ratio Metric")
        while row := lines.take(r"For (.+?) [Mm]ode, (.+)"):
            add(result["good_eye_ratio_metric"], row[1], row[2], row[0])
        while lines.rows:
            if row := lines.take(command):
                result["commands"].append(row[1])
            else:
                _measurement(result, lines.expect(_LANE))
        if not result["sides"]:
            raise ValueError("No PHY eye measurements")
        return result
