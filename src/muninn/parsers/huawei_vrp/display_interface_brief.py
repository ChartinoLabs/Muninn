"""Parse Huawei VRP 'display interface brief' output."""

import re
from itertools import pairwise
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import insert, interface_rows, port_name
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_interface_brief import (
        DisplayInterfaceBriefResultWithNulls,
    )


class InterfaceBrief(TypedDict, total=False):
    """States, utilization, errors and indented trunk membership."""

    phy: str
    protocol: str
    annotation: str
    trunk: str
    input_utilization_percent: float
    output_utilization_percent: float
    input_errors: int
    output_errors: int


class DisplayInterfaceBriefResult(TypedDict):
    """Interface summary by name."""

    interfaces: dict[InterfaceName, InterfaceBrief]


_HEADER = "Interface PHY Protocol InUti OutUti inErrors outErrors"


def _entry(values: list[str], line: str) -> InterfaceBrief:
    keys = (
        "phy",
        "protocol",
        "input_utilization_percent",
        "output_utilization_percent",
        "input_errors",
        "output_errors",
    )
    entry: dict[str, str | int | float] = {}
    for key, value in zip(keys, values, strict=True):
        if not populated(value.removesuffix("%")):
            continue
        if key.endswith("_percent"):
            if not re.fullmatch(r"\d+(?:\.\d+)?%", value):
                raise ValueError(f"Invalid utilization: {line}")
            entry[key] = float(value[:-1])
        elif key.endswith("_errors"):
            if not value.isdecimal():
                raise ValueError(f"Invalid error count: {line}")
            entry[key] = int(value)
        else:
            entry[key] = value
    return cast(InterfaceBrief, entry)


def _aligned_row(heading: str, row: str) -> list[str]:
    # The states are left-aligned and the four numerical columns right-aligned.
    labels = list(re.finditer(r"\S+", heading))
    # When an annotated port fills the first column VRP adds a space.
    if len(row.split()[0]) + len(row) - len(row.lstrip()) == labels[1].start():
        row = row[: labels[1].start()] + row[labels[1].start() :].removeprefix(" ")
    cuts = [
        0,
        labels[1].start(),
        labels[2].start(),
        *(m.end() for m in labels[2:6]),
        len(row),
    ]
    cells = [row[a:b].strip() for a, b in pairwise(cuts)]
    if not any(cells[1:]) or any(" " in cell for cell in cells):
        raise ValueError(f"Invalid interface row: {row}")
    return cells


@register(OS.HUAWEI_VRP, "display interface brief")
class DisplayInterfaceBriefParser(
    BaseParser[DisplayInterfaceBriefResult, "DisplayInterfaceBriefResultWithNulls"]
):
    """Parse 'display interface brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> DisplayInterfaceBriefResult:
        """Read the reported interface brief data."""
        interfaces: dict[str, InterfaceBrief] = {}
        parent = None
        heading, rows = interface_rows(output, _HEADER)
        for row in rows:
            token, *values = row.split()
            if len(values) < 6:
                token, *values = _aligned_row(heading, row)
            match = re.fullmatch(r"([^()]+)(?:\(([^()]+)\))?", token)
            if not match or len(values) != 6:
                raise ValueError(f"Invalid interface row: {row}")
            name = port_name(match[1], row)
            entry = _entry(values, row)
            if match[2]:
                entry["annotation"] = match[2]
            if row[0].isspace() and parent:
                entry["trunk"] = parent
            else:
                parent = name if name.startswith("Eth-Trunk") else None
            insert(interfaces, name, entry, row)
        return {"interfaces": interfaces}
