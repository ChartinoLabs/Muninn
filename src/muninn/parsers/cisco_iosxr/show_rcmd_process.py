"""Parse IOS-XR show rcmd process."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._rcmd import TIME

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_process import ResultWithNulls


ProcessName = Annotated[str, SchemaDoc("RCMD process name.")]
InstanceName = Annotated[str, SchemaDoc("Instance name as printed by RCMD.")]
InstanceId = Annotated[str, SchemaDoc("RCMD instance ID.")]


class Spf(TypedDict, total=False):
    """SPF counters labelled T/RC/NR/NI."""

    total: int
    rc: int
    nr: int
    ni: int


class Instance(TypedDict):
    """Activity for one instance ID."""

    update_time: str
    state: str
    deleted: str
    forward_reference: str
    spf_off: NotRequired[int]
    spf: Spf
    archived_spf: NotRequired[int]
    total_spt: NotRequired[int]


class NamedInstance(TypedDict):
    """Aggregate counters and per-ID state for an instance name."""

    update_time: str
    spf: Spf
    lsp_c: NotRequired[int]
    lsp_l: NotRequired[int]
    archived_spf: NotRequired[int]
    archived_lsp: NotRequired[int]
    instance_ids: NotRequired[dict[InstanceId, Instance]]


class Process(TypedDict):
    """Protocol and named instances for a process."""

    protocol: NotRequired[str]
    instances: dict[InstanceName, NamedInstance]


class Result(TypedDict):
    """RCMD processes."""

    processes: dict[ProcessName, Process]


_SPF = rf"Spf\(T/RC/NR/NI\): {NUMBER}/{NUMBER}/{NUMBER}/{NUMBER} "


def _spf(row: re.Match[str]) -> Spf:
    return Spf(**numbers(total=row[1], rc=row[2], nr=row[3], ni=row[4]))


def _instance(lines: Lines, time: str) -> NamedInstance:
    row = lines.require(
        _SPF + rf"LSP\(C/L\): {NUMBER}/{NUMBER} Arch\(Spf/Lsp\): {NUMBER}/{NUMBER}"
    )
    entry = NamedInstance(
        update_time=time,
        spf=_spf(row),
        **numbers(lsp_c=row[5], lsp_l=row[6], archived_spf=row[7], archived_lsp=row[8]),
    )
    while info := lines.take(
        rf"Inst-Id: (\S+) Upd-Time: ({TIME}) State: (.+?) Deleted: "
        rf"(\S+) FwdRef: (\S+) SpfOff: {NUMBER}"
    ):
        ids = entry.setdefault("instance_ids", {})
        check_new(ids, info[1], info[0])
        counters = lines.require(
            _SPF + rf"Arch\(Spf\): {NUMBER} Total\(Spt\): {NUMBER}"
        )
        ids[info[1]] = Instance(
            update_time=info[2],
            state=info[3],
            deleted=info[4],
            forward_reference=info[5],
            spf=_spf(counters),
            **numbers(spf_off=info[6], archived_spf=counters[5], total_spt=counters[6]),
        )
    return entry


@register(OS.CISCO_IOSXR, "show rcmd process")
class ShowRcmdProcessParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd process."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result = Result(processes={})
        while lines.line:
            row = lines.require(r"Protocol: (\S+)\s+Process Name: (\S+)")
            check_new(result["processes"], row[2], row[0])
            process = result["processes"][row[2]] = Process(instances={})
            if row[1] != "NA" and populated(row[1]):
                process["protocol"] = row[1]
            while name := lines.take(rf"Inst-Name: (\S+) Upd-Time: ({TIME})"):
                check_new(process["instances"], name[1], name[0])
                process["instances"][name[1]] = _instance(lines, name[2])
            if not process["instances"]:
                raise ValueError(lines.line or row[0])
        if not result["processes"]:
            raise ValueError("Missing RCMD process")
        return result
