"""Parse 'show virtual-service list' on NX-OS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert, named_rows, placeholder, text_cells
from ._tables import raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_virtual_service_list import (
        ShowVirtualServiceListResultWithNulls,
    )


ServiceName = Annotated[str, SchemaDoc("Virtual service name.")]


class Service(TypedDict, total=False):
    """Status and installed package."""

    status: str
    package_name: str


class ShowVirtualServiceListResult(TypedDict):
    """Virtual services by name."""

    virtual_services: dict[ServiceName, Service]


@register(OS.CISCO_NXOS, "show virtual-service list")
class ShowVirtualServiceListParser(
    BaseParser[ShowVirtualServiceListResult, "ShowVirtualServiceListResultWithNulls"]
):
    """Parse 'show virtual-service list' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVirtualServiceListResult:
        """Parse the CLI output."""
        rows = raw_lines(output)
        if (
            len(rows) < 2
            or rows[0] != "Virtual Service List:"
            or " ".join(rows[1].split()) != "Name Status Package Name"
        ):
            raise ValueError(f"Invalid virtual service table: {rows[:2]}")
        services: dict[str, Service] = {}
        offsets = (rows[1].index("Status"), rows[1].index("Package Name"))
        for name, row, skip in named_rows(rows[2:], *offsets):
            status, package = text_cells(row, offsets, skip)
            service: Service = {}
            if not placeholder(status):
                service["status"] = status
            if not placeholder(package) and package != "Not Available":
                service["package_name"] = package
            insert(services, name, service, row)
        if not services:
            raise ValueError("Missing virtual services")
        return {"virtual_services": services}
