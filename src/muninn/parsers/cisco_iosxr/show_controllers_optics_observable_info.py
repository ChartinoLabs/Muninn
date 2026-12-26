"""IOS-XR optical observables by port, measurement, and ID."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import (
    InterfaceName,
    SchemaDoc,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import aligned_cells, check_new, placeholder
from ._igp_lines import Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_optics_observable_info import (
        ResultWithNulls,
    )

Observable = Annotated[str, SchemaDoc("Observable name in brackets.")]
ReadingId = Annotated[str, SchemaDoc("Lane or module ID.")]


class Reading(TypedDict, total=False):
    """Reading and thresholds in the unit printed above the table."""

    value: int | float
    low_warning: int | float
    high_warning: int | float
    low_alarm: int | float
    high_alarm: int | float
    tca_warn_low: str
    tca_warn_high: str
    tca_alarm_low: str
    tca_alarm_high: str


class Measurement(TypedDict):
    """One optical parameter and its module or lane readings."""

    unit: NotRequired[str]
    readings: dict[ReadingId, Reading]


Observables = dict[Observable, Measurement]


class Result(TypedDict, total=False):
    """Only wildcard queries print port headings."""

    ports: dict[InterfaceName, Observables]
    observables: Observables


_COLUMNS = (
    "value",
    "low_warning",
    "high_warning",
    "low_alarm",
    "high_alarm",
    "tca_warn_low",
    "tca_warn_high",
    "tca_alarm_low",
    "tca_alarm_high",
)


def _reading(row: str, cells: list[str]) -> Reading:
    values: dict[str, object] = {}
    for index, (key, value) in enumerate(zip(_COLUMNS, cells, strict=True)):
        if not value or placeholder(value):
            continue
        if index >= 5 and not re.search(r"\s", value):
            values[key] = value
        elif re.fullmatch(r"[+-]?\d+", value):
            values[key] = int(value)
        elif re.fullmatch(r"[+-]?\d+(?:\.\d+)?(?:[Ee][+-]?\d+)?", value):
            values[key] = float(value)
        else:
            raise ValueError(row)
    return cast(Reading, values)


def _measurement(lines: Lines) -> Measurement:
    unit = lines.take(r"Unit:\s+(.+)")
    entry = Measurement(readings={})
    if unit and not placeholder(unit[1]):
        entry["unit"] = unit[1]
    header = lines.require(
        r"Id\s+Value\s+LowThreshWarn\s+HighThresWarn\s+"
        r"LowThreshAlarm\s+HighThreshAlarm\s+TCAWarn\s+TCAAlarm"
    )
    subhead = lines.require(r"Low\s+High\s+Low\s+High")
    starts = [m.start() for m in re.finditer(r"\S+", header[0])][1:-2]
    starts.extend(
        header[0].index("TCAWarn") + m.start() for m in re.finditer(r"\S+", subhead[0])
    )
    while lines.line and not lines.line.startswith(("[", "-")):
        row = lines.require(".+")[0]
        cells = row.split()
        if len(cells) != 10:
            cells = aligned_cells(row, *starts)
            if not re.fullmatch(r"\S+", cells[0]) or not any(cells[1:]):
                raise ValueError(row)
        check_new(entry["readings"], cells[0], row)
        entry["readings"][cells[0]] = _reading(row, cells[1:])
    if not entry["readings"]:
        raise ValueError(lines.line or "Missing optical readings")
    return entry


def _observables(lines: Lines) -> Observables:
    lines.require("Observable Information")
    data: Observables = {}
    while m := lines.take(r"\[(.+)\]"):
        check_new(data, m[1], m[0])
        data[m[1]] = _measurement(lines)
    if not data:
        raise ValueError(lines.line or "Missing optical observables")
    return data


@register(
    OS.CISCO_IOSXR,
    r"show controllers optics (?P<port>\d+(?:/\d+)+) observable-info",
    doc_template="show controllers optics <port> observable-info",
)
@register(OS.CISCO_IOSXR, "show controllers optics * observable-info")
@register(
    OS.CISCO_IOSXR,
    r"show controller optics (?P<port>\d+(?:/\d+)+) observable-info",
    doc_template="show controller optics <port> observable-info",
)
@register(OS.CISCO_IOSXR, "show controller optics * observable-info")
class ShowControllersOpticsObservableInfoParser(BaseParser[Result, "ResultWithNulls"]):
    """Read optical observables by port, measurement, and ID."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        if lines.line.startswith("Port:"):
            ports: dict[str, Observables] = {}
            while lines.line:
                m = lines.require(r"Port:\s+(\S+)")
                name = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
                check_new(ports, name, m[0])
                ports[name] = _observables(lines)
                lines.require("-+")
            return {"ports": ports}
        data = _observables(lines)
        if lines.line:
            raise ValueError(lines.line)
        return {"observables": data}
