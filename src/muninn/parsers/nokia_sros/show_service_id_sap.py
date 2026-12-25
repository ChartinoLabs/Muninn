"""Parser for 'show service id <id> sap' on Nokia SR OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros.show_service_sap_using import (
    ShowServiceSapUsingParser,
    ShowServiceSapUsingResult,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_service_id_sap import (
        ShowServiceIdSapResultWithNulls,
    )


class ShowServiceIdSapResult(TypedDict):
    """Service ID, SAP entries, and the printed SAP count."""

    service_id: str
    saps: ShowServiceSapUsingResult
    number_of_saps: int


@register(
    OS.NOKIA_SROS,
    r"show service id (?P<id>\d+) sap",
    doc_template="show service id <id> sap",
)
class ShowServiceIdSapParser(
    BaseParser[ShowServiceIdSapResult, "ShowServiceIdSapResultWithNulls"]
):
    """Parse the SAP summary for one service."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowServiceIdSapResult:
        """Include the service heading and count around the shared SAP table."""
        saps, service_id, count = ShowServiceSapUsingParser.parse_table(output)
        if service_id is None or count is None:
            raise ValueError("Missing service ID or SAP count")
        return {"service_id": service_id, "saps": saps, "number_of_saps": count}
