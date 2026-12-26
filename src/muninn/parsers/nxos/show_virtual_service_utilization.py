"""Parse 'show virtual-service utilization' on NX-OS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert
from ._routing import fields, present
from ._tables import blocks, check_new, lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_virtual_service_utilization import (
        ShowVirtualServiceUtilizationResultWithNulls,
    )


StorageName = Annotated[str, SchemaDoc("Storage name or mount path.")]


class Cpu(TypedDict, total=False):
    """Requested and actual application CPU utilization."""

    requested_application_utilization_percent: int
    actual_application_utilization_percent: int
    average_seconds: int
    state: str
    state_description: str


class Memory(TypedDict, total=False):
    """Allocated and used memory."""

    allocation_kb: int
    used_kb: int


class Storage(TypedDict, total=False):
    """File system utilization in the printed block size."""

    alias: str
    capacity_1k_blocks: int
    used_1k_blocks: int
    available_1k_blocks: int
    usage_percent: int


class ShowVirtualServiceUtilizationResult(TypedDict, total=False):
    """Virtual service utilization by resource."""

    cpu_utilization: Cpu
    memory_utilization: Memory
    storage_utilization: dict[StorageName, Storage]


_CPU = (
    r"Requested Application Utilization: "
    r"(?P<requested_application_utilization_percent>\S+) %",
    r"Actual Application Utilization: "
    r"(?P<actual_application_utilization_percent>\S+) % "
    r"\((?P<average_seconds>\S+) second average\)",
    r"CPU State: (?P<state>\S+) : (?P<state_description>.+)",
)
_MEMORY = (
    r"Memory Allocation: (?P<allocation_kb>\S+) KB",
    r"Memory Used: (?P<used_kb>\S+) KB",
)
_STORAGE = (
    r"Capacity\(1K blocks\): (?P<capacity_1k_blocks>\S+) "
    r"Used\(1K blocks\): (?P<used_1k_blocks>\S+)",
    r"Available\(1K blocks\): (?P<available_1k_blocks>\S+) Usage: "
    r"(?P<usage_percent>\S+) %",
)


def _storage(rows: list[str]) -> dict[str, Storage]:
    result: dict[str, Storage] = {}
    for header, body in blocks(rows, r"Name: (.+), Alias:(?: (.+))?"):
        entry = cast(
            Storage,
            fields(
                body,
                _STORAGE,
                capacity_1k_blocks=int,
                used_1k_blocks=int,
                available_1k_blocks=int,
                usage_percent=int,
            ),
        )
        if present(header[2]):
            entry["alias"] = header[2]
        insert(result, header[1], entry, header[0])
    return result


@register(
    OS.CISCO_NXOS,
    r"show virtual-service utilization name (?P<name>[^\s|]+)",
    doc_template="show virtual-service utilization name <name>",
)
class ShowVirtualServiceUtilizationParser(
    BaseParser[
        ShowVirtualServiceUtilizationResult,
        "ShowVirtualServiceUtilizationResultWithNulls",
    ]
):
    """Parse 'show virtual-service utilization' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVirtualServiceUtilizationResult:
        """Parse the CLI output."""
        rows = list(lines(output))
        if not rows or rows[0] != "Virtual-Service Utilization:":
            raise ValueError("Missing virtual service utilization heading")
        result: ShowVirtualServiceUtilizationResult = {}
        for header, body in blocks(rows[1:], r"(CPU|Memory|Storage) Utilization:"):
            check_new(result, header[1].lower() + "_utilization", header[0])
            if header[1] == "CPU":
                result["cpu_utilization"] = cast(
                    Cpu,
                    fields(
                        body,
                        _CPU,
                        requested_application_utilization_percent=int,
                        actual_application_utilization_percent=int,
                        average_seconds=int,
                    ),
                )
            elif header[1] == "Memory":
                result["memory_utilization"] = cast(
                    Memory, fields(body, _MEMORY, allocation_kb=int, used_kb=int)
                )
            else:
                result["storage_utilization"] = _storage(body)
        return result
