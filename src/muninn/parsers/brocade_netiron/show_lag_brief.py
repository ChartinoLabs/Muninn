"""Parse Brocade NetIron 'show lag brief' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    MISSING,
    cells,
    fields,
    flag,
    heading,
    insert,
    lines,
    match,
    port,
    ports,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_lag_brief import (
        ShowLagBriefResultWithNulls,
    )


LagName = Annotated[str, SchemaDoc("Link aggregation group name.")]


class Lag(TypedDict, total=False):
    """Deployment, trunk, and member ports of one LAG."""

    type: str
    deploy: bool
    trunk: int
    primary: str
    ports: list[str]


class ShowLagBriefResult(TypedDict):
    """LAG and trunk totals, LACP parameters, and groups by name."""

    total_lags: NotRequired[int]
    total_lags_100_40g: NotRequired[int]
    deployed_lags: NotRequired[int]
    deployed_lags_100_40g: NotRequired[int]
    trunks_created: NotRequired[int]
    trunks_available: NotRequired[int]
    trunks_created_100_40g: NotRequired[int]
    trunks_available_100_40g: NotRequired[int]
    lacp_system_priority: NotRequired[int]
    lacp_system_id: NotRequired[str]
    lacp_long_timeout: NotRequired[int]
    lacp_default_long_timeout: NotRequired[int]
    lacp_short_timeout: NotRequired[int]
    lacp_default_short_timeout: NotRequired[int]
    lags: dict[LagName, Lag]


_SUMMARY = {
    r"Total number of LAGs\s*:\s*(\S+), 100/40g : (\S+)": (
        "total_lags",
        "total_lags_100_40g",
    ),
    r"Total number of deployed LAGs\s*:\s*(\S+), 100/40g : (\S+)": (
        "deployed_lags",
        "deployed_lags_100_40g",
    ),
    r"Total number of trunks created\s*:\s*(\S+) \((\S+) available\), "
    r"100/40g : (\S+) \((\S+) available\)": (
        "trunks_created",
        "trunks_available",
        "trunks_created_100_40g",
        "trunks_available_100_40g",
    ),
    r"LACP System Priority / ID\s*:\s*(\S+) / (\S+)": (
        "lacp_system_priority",
        "lacp_system_id",
    ),
    r"LACP Long timeout\s*:\s*(\S+), default: (\S+)": (
        "lacp_long_timeout",
        "lacp_default_long_timeout",
    ),
    r"LACP Short timeout\s*:\s*(\S+), default: (\S+)": (
        "lacp_short_timeout",
        "lacp_default_short_timeout",
    ),
}
_NUMBERS = tuple(
    name for names in _SUMMARY.values() for name in names if name != "lacp_system_id"
)


def _lag(row: str) -> tuple[str, Lag]:
    # An undeployed group can leave Trunk or Primary blank.
    if row[31:32].strip() and row[32:37].isspace():
        for left, right in ((37, 44), (44, 56)):
            if row[left:right].isspace():
                row = row[:left] + "-" + row[left + 1 :]
    name, kind, deploy, trunk, primary, members = match(
        rf"(.+?)\s+(\S+)\s+(\S+)\s+(\d+|{MISSING})\s+(\d+/\d+|{MISSING})"
        rf"(?:\s+(e .+|{MISSING}))?",
        row,
    ).groups()
    entry = cast(Lag, cells(row, ("type", "trunk"), (kind, trunk), numbers=("trunk",)))
    if populated(deploy):
        entry["deploy"] = flag(deploy, row, "y", "n")
    if populated(primary):
        entry["primary"] = port(primary)
    if populated(members):
        entry["ports"] = ports(members, row)
    return name, entry


@register(OS.BROCADE_NETIRON, "show lag brief")
class ShowLagBriefParser(BaseParser[ShowLagBriefResult, "ShowLagBriefResultWithNulls"]):
    """Parse 'show lag brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLagBriefResult:
        """Parse the output of 'show lag brief'."""
        # The CLI wraps a long port list even in the middle of "to".
        rows = lines(
            re.sub(r" t[ \t]*\r?\n[ \t]*", " t", output), cls.command, wrapped=True
        )
        start = next(
            (i for i, row in enumerate(rows) if row.startswith("LAG ")), len(rows)
        )
        result = ShowLagBriefResult(lags={})
        cast(dict, result).update(fields(rows[:start], _SUMMARY, numbers=_NUMBERS))
        for row in heading(rows[start:], "LAG Type Deploy Trunk Primary Port List"):
            name, entry = _lag(row)
            insert(result["lags"], name, entry, row)
        return result
