"""Parse 'show virtual-service global' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import counts, insert
from ._fabric import Field, read_fields
from ._fields import counter_cells
from ._tables import raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_virtual_service_global import (
        ShowVirtualServiceGlobalResultWithNulls,
    )


Resource = Annotated[
    str, SchemaDoc("Virtualized resource name including its printed unit.")
]


class Limit(TypedDict, total=False):
    """Virtualization limit in the units of this resource."""

    quota: int
    committed: int
    available: int


class ShowVirtualServiceGlobalResult(TypedDict, total=False):
    """Global service state and resource virtualization limits."""

    infrastructure_version: str
    total_virtual_services_installed: int
    total_virtual_services_activated: int
    machine_types_supported: str
    machine_types_disabled: str
    maximum_vcpus_per_virtual_service: int
    resource_virtualization_limits: dict[Resource, Limit]


_FIELDS: dict[str, Field] = {
    "Infrastructure version": ("infrastructure_version", str),
    "Total virtual services installed": ("total_virtual_services_installed", int),
    "Total virtual services activated": ("total_virtual_services_activated", int),
    "Machine types supported": ("machine_types_supported", str),
    "Machine types disabled": ("machine_types_disabled", str),
    "Maximum VCPUs per virtual service": ("maximum_vcpus_per_virtual_service", int),
}


def _limits(rows: list[str]) -> dict[str, Limit]:
    if not rows or " ".join(rows[0].split()) != "Name Quota Committed Available":
        raise ValueError(f"Invalid resource headings: {rows[:1]}")
    limits: dict[str, Limit] = {}
    positions = tuple(m.end() for m in re.finditer(r"\S+", rows[0]))[1:]
    for row in rows[1:]:
        if set(row) == {"-"}:
            continue
        name = re.match(r".+? \([^)]+\)(?=\s|$)", row)
        if not name:
            raise ValueError(f"Invalid resource limit: {row}")
        cells = counter_cells(row, positions, name.end())
        values = counts(("quota", "committed", "available"), cells, row)
        insert(limits, name[0], cast(Limit, values), row)
    return limits


@register(OS.CISCO_NXOS, "show virtual-service global")
class ShowVirtualServiceGlobalParser(
    BaseParser[
        ShowVirtualServiceGlobalResult, "ShowVirtualServiceGlobalResultWithNulls"
    ]
):
    """Parse 'show virtual-service global' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVirtualServiceGlobalResult:
        """Parse the CLI output."""
        rows = [r.strip() for r in raw_lines(output)]
        if (
            not rows
            or rows[0] != "Virtual Service Global State and Virtualization Limits:"
        ):
            raise ValueError("Missing virtual service heading")
        heading = "Resource virtualization limits:"
        end = rows.index(heading) if heading in rows else len(rows)
        result = cast(ShowVirtualServiceGlobalResult, read_fields(rows[1:end], _FIELDS))
        if end < len(rows):
            result["resource_virtualization_limits"] = _limits(rows[end + 1 :])
        if not result:
            raise ValueError("Missing virtual service state")
        return result
