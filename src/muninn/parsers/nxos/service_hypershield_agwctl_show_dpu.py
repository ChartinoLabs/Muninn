"""Parse NX-OS DPU health and policy synchronization."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._multicast import aligned
from muninn.parsers.nxos._routing import present, row_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.service_hypershield_agwctl_show_dpu import (
        ServiceHypershieldAgwctlShowDpuResultWithNulls,
    )


DpuId = Annotated[str, SchemaDoc("DPU number.")]


class PolicySync(TypedDict, total=False):
    """Policy synchronization status and counts."""

    state: str
    desired: int
    installed: int
    pending: int


class Dpu(TypedDict, total=False):
    """DPU versions, crash history, and policy counters."""

    last_ping: str
    healthy: bool | str
    uid: str
    hardware: str
    agent: str
    datapath: str
    dpu_reboot: int
    last_dpu_reboot_time: str
    dp_crash: int
    last_dp_crash_time: str
    last_fwa_crash_time: str
    dpu_reconnects: int
    policy_sync: PolicySync


class ServiceHypershieldAgwctlShowDpuResult(TypedDict):
    """Client reply and DPU health table."""

    client_response: str
    dpus: dict[DpuId, Dpu]


_HEADER = (
    "lastPing healthy dpu uid hardware agent datapath dpuReboot lastDpuRebootTime "
    "dpCrash lastDpCrashTime lastFwaCrashTime dpuReconnects policySync"
)
_ROW = re.compile(
    r"(?P<last_ping>\S+)\s+(?P<healthy>\S+)\s+(?P<dpu>\d+)\s+(?P<uid>\S+)\s+"
    r"(?P<hardware>\S+)\s+(?P<agent>\S+)\s+(?P<datapath>\S+)\s+"
    r"(?P<dpu_reboot>\S+)\s+(?P<last_dpu_reboot_time>\S+)\s+"
    r"(?P<dp_crash>\S+)\s+(?P<last_dp_crash_time>\S+)\s+"
    r"(?P<last_fwa_crash_time>\S+)\s+(?P<dpu_reconnects>\S+)(?:\s+(?P<sync>.+))?"
)
_SYNC = re.compile(
    r"(?P<state>[^()]+?)(?: \(desired=(?P<desired>\S+)"
    r" installed=(?P<installed>\S+) pending=(?P<pending>\S+)\))?"
)


def _health(value: str) -> bool | str:
    return {"true": True, "false": False}.get(value, value)


def _dpu(m: re.Match[str]) -> Dpu:
    values = row_fields(
        m, healthy=_health, dpu_reboot=int, dp_crash=int, dpu_reconnects=int
    )
    values.pop("dpu")
    values.pop("sync", None)
    entry = cast(Dpu, values)
    if present(m["sync"]):
        if not (sync := _SYNC.fullmatch(m["sync"])):
            raise ValueError(f"Invalid policy synchronization: {m[0]}")
        entry["policy_sync"] = cast(
            PolicySync, row_fields(sync, desired=int, installed=int, pending=int)
        )
    return entry


@register(OS.CISCO_NXOS, "service system hypershield connect session ./agwctl show_dpu")
class ServiceHypershieldAgwctlShowDpuParser(
    BaseParser[
        ServiceHypershieldAgwctlShowDpuResult,
        "ServiceHypershieldAgwctlShowDpuResultWithNulls",
    ]
):
    """Parse DPU health and policy synchronization."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ServiceHypershieldAgwctlShowDpuResult:
        """Parse the CLI output."""
        rows = lines(
            output,
            r"service system hypershield connect session \./agwctl show_dpu",
            keep_indent=True,
        )
        first = next(rows, "")
        data = next(rows, "")
        header = next(rows, "")
        if (
            not (client := re.fullmatch(r"Client got: (.+)", first))
            or data != "Data:"
            or " ".join(header.split()) != _HEADER
        ):
            raise ValueError(f"Expected DPU health heading: {first} {data} {header}")
        result = ServiceHypershieldAgwctlShowDpuResult(
            client_response=client[1], dpus={}
        )
        starts = tuple(m.start() for m in re.finditer(r"\S+", header))
        for row in rows:
            # The policy status can span several words in the last column.
            cells = aligned(row, starts, r"\S+(?: \S+)*").strip()
            if not (m := _ROW.fullmatch(cells)):
                raise ValueError(f"Invalid DPU: {row}")
            insert(result["dpus"], m["dpu"], _dpu(m), row)
        if not result["dpus"]:
            raise ValueError("No DPU health rows")
        return result
