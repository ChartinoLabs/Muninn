"""Parser for 'show service service-using' on Nokia SR OS."""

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
    from muninn.nulls.nokia_sros.show_service_service_using import (
        ShowServiceServiceUsingResultWithNulls,
    )


class ServiceEntry(TypedDict):
    """Service type, states, customer, and name."""

    type: str
    admin_state: str
    oper_state: str
    customer_id: NotRequired[str]
    service_name: NotRequired[str]


class ShowServiceServiceUsingResult(TypedDict):
    """Service summary with any filters printed in the title."""

    service_type: NotRequired[str]
    customer_id: NotRequired[str]
    services: dict[ServiceId, ServiceEntry]
    matching_services: int


_TITLE = re.compile(r"Services(?:\s+\[(\S+)\]\s+Customer\s+(\d+))?")
_ROW = re.compile(r"(\d+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s{12,}|\s+(\S+)\s*|$)(.*)")


@register(OS.NOKIA_SROS, "show service service-using")
class ShowServiceServiceUsingParser(
    BaseParser[ShowServiceServiceUsingResult, "ShowServiceServiceUsingResultWithNulls"]
):
    """Parse service states and customer assignments."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowServiceServiceUsingResult:
        """Parse 'show service service-using' output."""
        rows, count = counted_rows(
            output,
            "Matching Services",
            "ServiceId Type Adm Opr CustomerId Service Name",
        )
        if not rows or not (title := _TITLE.fullmatch(rows[0])):
            raise ValueError(f"Expected Services title, got {rows[:1]}")
        result = ShowServiceServiceUsingResult(services={}, matching_services=count)
        if title[1]:
            result["service_type"] = title[1]
            result["customer_id"] = title[2]
        for line in rows[1:]:
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid service row: {line}")
            service_id, service_type, admin, oper, customer, name = match.groups()
            entry = ServiceEntry(
                type=service_type,
                admin_state=admin,
                oper_state=oper,
            )
            if reported(customer):
                if not customer.isdecimal():
                    raise ValueError(f"Invalid service customer: {line}")
                entry["customer_id"] = customer
            if reported(name):
                entry["service_name"] = name
            add_entry(result["services"], service_id, entry, line)
        if count and not result["services"]:
            raise ValueError("Missing service rows")
        return result
