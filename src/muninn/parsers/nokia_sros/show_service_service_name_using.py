"""Parser for 'show service service-name-using' on Nokia SR OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._tables import (
    ServiceId,
    add_entry,
    counted_rows,
    reported,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_service_service_name_using import (
        ShowServiceServiceNameUsingResultWithNulls,
    )


class NamedService(TypedDict):
    """Service name and type for a service ID."""

    service_name: NotRequired[str]
    type: str


class ShowServiceServiceNameUsingResult(TypedDict):
    """Services indexed by ID so truncated names can repeat."""

    services: dict[ServiceId, NamedService]
    matching_services: int


_ROW = re.compile(r"(.+?\s{2,}|.{62})(\S+)\s+(\d+)")


@register(OS.NOKIA_SROS, "show service service-name-using")
class ShowServiceServiceNameUsingParser(
    BaseParser[
        ShowServiceServiceNameUsingResult, "ShowServiceServiceNameUsingResultWithNulls"
    ]
):
    """Parse the services by name table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowServiceServiceNameUsingResult:
        """Parse 'show service service-name-using' output."""
        rows, count = counted_rows(
            output,
            "Matching Services",
            "Services By Name",
            "Service Name Type Service Id",
        )
        services: dict[str, NamedService] = {}
        for line in rows:
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid service name row: {line}")
            name, service_type, service_id = match.groups()
            name = name.rstrip()
            entry = NamedService(type=service_type)
            if reported(name):
                entry["service_name"] = name
            add_entry(services, service_id, entry, line)
        return {"services": services, "matching_services": count}
