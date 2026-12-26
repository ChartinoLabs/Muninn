"""Parse IOS-XE show ospfv3 <process-id> statistic detail output."""

import re
from itertools import islice
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import table_values
from muninn.parsers.iosxe._ospfv3 import (
    NUMBER,
    blocks,
    insert,
    parse_processes,
    read_fields,
    reported,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    AdvertisingRouter,
    AreaId,
    LinkStateId,
    OspfProcessId,
    SchemaDoc,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_statistic_detail import (
        ShowOspfv3StatisticDetailResultWithNulls,
    )


SpfNumber = Annotated[str, SchemaDoc("SPF execution number.")]
LsaType = Annotated[str, SchemaDoc("LS type abbreviation.")]


class CalculationTime(TypedDict, total=False):
    """SPF calculation times in milliseconds."""

    spt: int
    prefix: int
    d_int: int
    sum: int
    d_sum: int
    ext: int
    d_ext: int
    total: int


class SpfEntry(TypedDict):
    """One SPF calculation and the LSAs that changed."""

    executed_ago: str
    spf_type: str
    calculation_time_ms: NotRequired[CalculationTime]
    lsids_processed: NotRequired[dict[LsaType, int]]
    change_record: NotRequired[str]
    lsas_changed: NotRequired[int]
    changed_lsas: NotRequired[dict[AdvertisingRouter, dict[LinkStateId, list[str]]]]


class AreaEntry(TypedDict):
    """SPF statistics for an area."""

    spf_executions: NotRequired[int]
    spf: NotRequired[dict[SpfNumber, SpfEntry]]


class FamilyEntry(TypedDict):
    """SPF statistics for one address family."""

    router_id: str
    areas: dict[AreaId, AreaEntry]


class ProcessEntry(TypedDict):
    """Address families in one OSPFv3 process."""

    address_families: dict[AddressFamily, FamilyEntry]


class ShowOspfv3StatisticDetailResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_AREA = re.compile(rf"Area (\S+): SPF algorithm executed ({NUMBER}) times")
_SPF = re.compile(r"SPF (\d+) executed (\S+) ago, SPF type (.+)")
_CHANGED = "Changed LSAs. Recorded is Advertising Router, LSID and LS type:"
_COLUMNS = "SPT Prefix D-Int Sum D-Sum Ext D-Ext Total"


def _align_times(output: str) -> str:
    # The process reader strips indentation, including a blank first time.
    lines = output.splitlines()
    for i, line in enumerate(lines[:-1]):
        if " ".join(line.split()) == _COLUMNS and lines[i + 1].strip():
            positions = [m.start() for m in re.finditer(r"\S+", line)]
            values = table_values(lines[i + 1], 0, positions)
            lines[i + 1] = " ".join(v or "-" for v in values)
    return "\n".join(lines)


def _times(lines: list[str]) -> dict[str, int]:
    if len(lines) < 2 or " ".join(lines[0].split()) != _COLUMNS:
        raise ValueError(f"Invalid calculation time table: {lines[:2]}")
    values = re.findall(r"(?i:not set)|\S+", lines[1])
    if len(values) != 8 or any(reported(v) and not v.isdecimal() for v in values):
        raise ValueError(f"Invalid calculation times: {lines[1]}")
    keys = _COLUMNS.lower().replace("-", "_").split()
    return {k: int(v) for k, v in zip(keys, values, strict=True) if reported(v)}


def _processed(line: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in line.removeprefix("LSIDs processed ").split():
        if not (match := re.fullmatch(rf"([^:]+):({NUMBER})", item)):
            raise ValueError(f"Invalid LSID counts: {line}")
        if reported(match[2]):
            insert(counts, match[1], int(match[2]), line)
    return counts


def _changed(lines: list[str]) -> dict:
    lsas: dict = {}
    for line in lines:
        for token in line.split():
            match = re.fullmatch(rf"({IPV4_ADDRESS})/(\S+)\((\S+)\)", token)
            if not match:
                raise ValueError(f"Invalid changed LSA: {line}")
            types = lsas.setdefault(match[1], {}).setdefault(match[2], [])
            if match[3] in types:
                raise ValueError(f"Duplicate changed LSA: {line}")
            types.append(match[3])
    return lsas


def _execution(header: re.Match[str], body: list[str]) -> dict:
    entry: dict = {"executed_ago": header[2], "spf_type": header[3]}
    rows = iter(body)
    for line in rows:
        if line == "SPF calculation time (in msec):":
            insert(entry, "calculation_time_ms", _times(list(islice(rows, 2))), line)
        elif line.startswith("LSIDs processed "):
            insert(entry, "lsids_processed", _processed(line), line)
        elif line == _CHANGED:
            insert(entry, "changed_lsas", _changed(list(rows)), line)
        elif not read_fields(
            line, entry, _DETAILS, numbers=frozenset({"lsas_changed"})
        ):
            raise ValueError(f"Invalid SPF detail: {line}")
    return entry


_DETAILS = (
    re.compile(r"Change record (?P<change_record>.+)"),
    re.compile(rf"LSAs changed (?P<lsas_changed>{NUMBER})"),
)


def _parse_family(lines: list[str]) -> dict[str, object]:
    areas: dict[str, dict] = {}
    for area, body in blocks(lines, _AREA):
        entry: dict = {}
        if reported(area[2]):
            entry["spf_executions"] = int(area[2])
        for header, rows in blocks(body, _SPF):
            insert(
                entry.setdefault("spf", {}),
                header[1],
                _execution(header, rows),
                header[0],
            )
        insert(areas, area[1], entry, area[0])
    return {"areas": areas}


@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 (?P<process_id>\d+) statistic detail",
    doc_template="show ospfv3 <process-id> statistic detail",
)
class ShowOspfv3StatisticDetailParser(
    BaseParser[
        ShowOspfv3StatisticDetailResult, "ShowOspfv3StatisticDetailResultWithNulls"
    ]
):
    """Parse show ospfv3 <process-id> statistic detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3StatisticDetailResult:
        """Read the reported ospfv3 <process-id> statistic detail data."""
        return ShowOspfv3StatisticDetailResult(
            processes=parse_processes(_align_times(output), _parse_family)
        )
