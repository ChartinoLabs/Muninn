"""Parse Ruckus FastIron 'show lag brief' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    columns,
    fields,
    flag,
    insert,
    lines,
    named_rows,
    port,
    take,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_lag_brief import ShowLagBriefResultWithNulls


LagName = Annotated[str, SchemaDoc("LAG name.")]


class Lag(TypedDict, total=False):
    """Deployment, trunk, and port list columns."""

    type: str
    deploy: bool
    trunk: int
    primary: str
    port_list: str


class ShowLagBriefResult(TypedDict):
    """LACP settings and LAG status by name."""

    total_lags: int
    deployed_lags: int
    trunks_created: int
    trunks_available: int
    lacp_system_priority: int
    lacp_system_id: str
    lacp_long_timeout: NotRequired[int]
    lacp_long_timeout_default: NotRequired[int]
    lacp_short_timeout: NotRequired[int]
    lacp_short_timeout_default: NotRequired[int]
    lags: dict[LagName, Lag]


def _port_list(value: str, row: str) -> str:
    members = re.fullmatch(r"e (\S+)(?: to (\S+))?", value)
    if not members:
        raise ValueError(f"Invalid LAG port list: {row}")
    return "e " + " to ".join(port(name, row) for name in members.groups() if name)


def _lags(rows: list[str]) -> dict[str, Lag]:
    heading = take(rows, r"LAG\s+Type\s+Deploy\s+Trunk\s+Primary\s+Port List")
    # A full-width name runs directly into the type.
    boundary = heading[0].index("Type")
    lags: dict[str, Lag] = {}
    labels = heading[0].replace("Port List", "Port_List")
    for row in named_rows(rows, boundary):
        values = row.split(maxsplit=5)
        if len(values) != 6 or not values[5].startswith("e "):
            values = columns(row, labels, text=(0, 5))
        name, kind, deploy, trunk, primary, members = values
        if not populated(name) or not any((deploy, trunk, primary, members)):
            raise ValueError(f"Invalid LAG: {row}")
        entry = cast(Lag, fields(row, "type trunk", (kind, trunk), numbers=("trunk",)))
        if populated(deploy):
            entry["deploy"] = flag(deploy, row, short=True)
        if populated(primary):
            entry["primary"] = port(primary, row)
        if populated(members):
            entry["port_list"] = _port_list(members, row)
        insert(lags, name, entry, row)
    if not lags:
        raise ValueError("Missing LAG rows")
    return lags


@register(OS.RUCKUS_FASTIRON, "show lag brief")
class ShowLagBriefParser(BaseParser[ShowLagBriefResult, "ShowLagBriefResultWithNulls"]):
    """Parse 'show lag brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLagBriefResult:
        """Parse the output of 'show lag brief'."""
        rows = lines(output, cls.command, aligned=True)
        total = take(rows, r"Total number of LAGs:\s*(\d+)")
        deployed = take(rows, r"Total number of deployed LAGs:\s*(\d+)")
        trunks = take(
            rows, r"Total number of trunks created:\s*(\d+) \((\d+) available\)"
        )
        system = take(rows, r"LACP System Priority / ID:\s*(\d+) / (\S+)")
        timers: dict = {}
        while rows and rows[0].startswith("LACP "):
            timer = take(rows, r"LACP (Long|Short) timeout:\s*(\S+), default: (\S+)")
            key = "lacp_" + timer[1].lower() + "_timeout"
            keys = (key, key + "_default")
            for k, value in fields(
                timer[0], " ".join(keys), timer.groups()[1:], numbers=keys
            ).items():
                insert(timers, k, value, timer[0])
        return ShowLagBriefResult(
            total_lags=int(total[1]),
            deployed_lags=int(deployed[1]),
            trunks_created=int(trunks[1]),
            trunks_available=int(trunks[2]),
            lacp_system_priority=int(system[1]),
            lacp_system_id=system[2],
            **timers,
            lags=_lags(rows),
        )
