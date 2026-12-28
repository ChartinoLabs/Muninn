"""Parse Linux qm list output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._guest_table import counts, guest_rows

if TYPE_CHECKING:
    from muninn.nulls.linux.qm_list import QmListResultWithNulls

VmId = Annotated[str, SchemaDoc("Virtual machine ID.")]


class VirtualMachine(TypedDict, total=False):
    """Virtual machine state, resources, and process ID."""

    name: str
    status: str
    memory_mb: int
    bootdisk_gb: float
    pid: int


class QmListResult(TypedDict):
    """Proxmox virtual machines by VMID."""

    vms: dict[VmId, VirtualMachine]


@register(OS.LINUX, "qm list")
class QmListParser(BaseParser[QmListResult, "QmListResultWithNulls"]):
    """Parse qm list on Linux."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> QmListResult:
        """Read the CLI output."""
        vms: dict[str, VirtualMachine] = {}
        for m in guest_rows(
            output,
            "qm list",
            "VMID NAME STATUS MEM(MB) BOOTDISK(GB) PID",
            r"(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)",
        ):
            entry = cast(VirtualMachine, counts(m, memory_mb=m[4], pid=m[6]))
            if populated(m[2]):
                entry["name"] = m[2]
            if populated(m[3]):
                entry["status"] = m[3]
            if populated(m[5]):
                if not re.fullmatch(r"\d+(?:\.\d+)?", m[5]):
                    raise ValueError(m[0])
                entry["bootdisk_gb"] = float(m[5])
            vms[m[1]] = entry
        return {"vms": vms}
