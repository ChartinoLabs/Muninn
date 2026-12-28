"""Parse Linux pct list output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._guest_table import guest_rows

if TYPE_CHECKING:
    from muninn.nulls.linux.pct_list import PctListResultWithNulls

VmId = Annotated[str, SchemaDoc("Container VMID.")]


class Container(TypedDict, total=False):
    """Container status, optional lock, and name."""

    status: str
    lock: str
    name: str


class PctListResult(TypedDict):
    """Proxmox containers by VMID."""

    containers: dict[VmId, Container]


@register(OS.LINUX, "pct list")
class PctListParser(BaseParser[PctListResult, "PctListResultWithNulls"]):
    """Parse pct list on Linux."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> PctListResult:
        """Read the CLI output."""
        containers: dict[str, Container] = {}
        for m in guest_rows(
            output,
            "pct list",
            "VMID Status Lock Name",
            r"(\d+)\s+(\S+)\s+(\S+)\s+(\S+)",
        ):
            entry = Container()
            if populated(m[2]):
                entry["status"] = m[2]
            if populated(m[3]):
                entry["lock"] = m[3]
            if populated(m[4]):
                entry["name"] = m[4]
            containers[m[1]] = entry
        return {"containers": containers}
