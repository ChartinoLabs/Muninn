"""Parse IOS-XR show isis [instance <instance>] fast-reroute summary."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_fast_reroute_summary import ResultWithNulls

InstanceId = Annotated[str, SchemaDoc("IS-IS instance name or number.")]
FrrLevel = Annotated[str, SchemaDoc("IS-IS level label, such as `L1` or `L2`.")]


class Priorities(TypedDict):
    """Values by priority, including the total."""

    critical: int | float
    high: int | float
    medium: int | float
    low: int | float
    total: int | float


class Level(TypedDict, total=False):
    """Reachability and coverage for one level."""

    all_paths_protected: Priorities
    some_paths_protected: Priorities
    unprotected: Priorities
    protection_coverage_percent: Priorities


class Result(TypedDict):
    """Counts by instance, topology and level."""

    instances: dict[InstanceId, dict[AddressFamily, dict[FrrLevel, Level]]]


def _row(level: Level, line: str) -> None:
    for label in (
        "All paths protected",
        "Some paths protected",
        "Unprotected",
        "Protection coverage",
    ):
        if line.startswith(label):
            key = label.lower().replace(" ", "_")
            values = line[len(label) :].split()
            numbers: list[int | float]
            if label == "Protection coverage":
                key += "_percent"
                numbers = [float(x.removesuffix("%")) for x in values]
            else:
                numbers = [int(x) for x in values]
            critical, high, medium, low, total = numbers
            cast(dict[str, Priorities], level)[key] = Priorities(
                critical=critical, high=high, medium=medium, low=low, total=total
            )
            break


@register(
    OS.CISCO_IOSXR,
    r"show isis(?: instance (?P<instance>\S+))? fast-reroute summary",
    doc_template="show isis [instance <instance>] fast-reroute summary",
)
class ShowIsisFastRerouteSummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show isis [instance <instance>] fast-reroute summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.ISIS}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(instances={})
        levels = None
        level = None
        for line in map(str.strip, output.splitlines()):
            if m := re.fullmatch(r"IS-IS (\S+) (.+) FRR summary", line):
                levels = result["instances"].setdefault(m[1], {}).setdefault(m[2], {})
                level = None
            elif levels is not None and (
                m := re.fullmatch(r"Prefixes reachable in (\S+)", line)
            ):
                level = levels.setdefault(m[1], {})
            elif level is not None:
                _row(level, line)
        if not result["instances"]:
            raise ValueError("Missing FRR summary")
        return result
