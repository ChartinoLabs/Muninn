"""Parse NX-OS 'show isis hostname detail vrf <vrf>' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import IsisInstance, VrfName
from muninn.tags import ParserTag

from ._isis import Level, LspId, process_tables
from ._tables import insert, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_isis_hostname import ShowIsisHostnameResultWithNulls


class Hostname(TypedDict):
    """Dynamic hostname and any marker on its LSP ID."""

    hostname: NotRequired[str]
    marker: NotRequired[str]


class IsisVrf(TypedDict):
    """Hostnames by level and LSP ID."""

    levels: dict[Level, dict[LspId, Hostname]]


class IsisProcess(TypedDict):
    """Dynamic hostname tables by VRF."""

    vrfs: dict[VrfName, IsisVrf]


class ShowIsisHostnameResult(TypedDict):
    """IS-IS hostname tables by process."""

    processes: dict[IsisInstance, IsisProcess]


def _table(rows: list[str]) -> IsisVrf:
    vrf = IsisVrf(levels={})
    for line in rows:
        if line == "Level LSP ID Dynamic hostname":
            continue
        if not (
            m := re.fullmatch(
                r"(\d+) (\S+\.[\da-fA-F]{2}-[\da-fA-F]{2})(\*?)(?: (\S+))?", line
            )
        ):
            raise ValueError(f"Invalid hostname row: {line}")
        entry = Hostname()
        if present(m[4]):
            entry["hostname"] = m[4]
        if m[3]:
            entry["marker"] = m[3]
        insert(vrf["levels"].setdefault(m[1], {}), m[2], entry)
    return vrf


@register(
    OS.CISCO_NXOS,
    r"show isis hostname detail vrf (?P<vrf>[^\s|]+)",
    doc_template="show isis hostname detail vrf <vrf>",
)
class ShowIsisHostnameParser(
    BaseParser[ShowIsisHostnameResult, "ShowIsisHostnameResultWithNulls"]
):
    """Parse show isis hostname detail vrf <vrf> on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisHostnameResult:
        """Parse the CLI output."""
        processes: dict[str, IsisProcess] = {}
        for process, vrf, rows in process_tables(output, "dynamic hostname table "):
            vrfs = processes.setdefault(process, {"vrfs": {}})["vrfs"]
            insert(vrfs, vrf, _table(rows))
        return {"processes": processes}
