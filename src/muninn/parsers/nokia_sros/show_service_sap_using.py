"""Parser for 'show service sap-using' command on Nokia SR OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._tables import (
    add_entry,
    reported,
    table_columns,
    table_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_service_sap_using import (
        ShowServiceSapUsingResultWithNulls,
    )


SapId = Annotated[
    str, SchemaDoc("Port or LAG ID with the encapsulation ID when shown.")
]


class SapEntry(TypedDict):
    """Schema for a single SAP entry."""

    service_id: str
    ingress_qos: NotRequired[str]
    ingress_filter: NotRequired[str]
    egress_qos: NotRequired[str]
    egress_filter: NotRequired[str]
    admin_state: str
    oper_state: str


# Top-level result is a dict keyed by SAP ID (PortId)
ShowServiceSapUsingResult = dict[SapId, SapEntry]


@register(OS.NOKIA_SROS, "show service sap-using")
class ShowServiceSapUsingParser(
    BaseParser[ShowServiceSapUsingResult, "ShowServiceSapUsingResultWithNulls"]
):
    """Parser for 'show service sap-using' command on Nokia SR OS.

    Parses the tabular SAP summary output, returning a dict keyed
    by SAP ID (PortId) with each value containing SAP attributes.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.INTERFACES,
        }
    )

    _TITLE = re.compile(r"SAP\(Summary\), Service (\d+)")
    _SUMMARY = re.compile(r"Number of SAPs\s*:\s*(\d+)")

    @classmethod
    def parse(cls, output: str) -> ShowServiceSapUsingResult:
        """Parse 'show service sap-using' output on Nokia SR OS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Dict keyed by SAP ID (PortId), each value a SapEntry dict.

        Raises:
            ValueError: If no SAP entries can be parsed.
        """
        return cls.parse_table(output)[0]

    @classmethod
    def parse_table(
        cls, output: str
    ) -> tuple[ShowServiceSapUsingResult, str | None, int | None]:
        """Read the shared SAP rows and any service-specific summary."""
        result: ShowServiceSapUsingResult = {}
        service_id = None
        count = None
        for line in table_lines(
            output,
            "Service Access Points",
            "PortId SvcId Ing. Ing. Egr. Egr. Adm Opr",
            "QoS Fltr QoS Fltr",
        ):
            if count is not None:
                raise ValueError(f"Unexpected row after SAP count: {line}")
            if title := cls._TITLE.fullmatch(line):
                if service_id is not None or result:
                    raise ValueError(f"Unexpected SAP title: {line}")
                service_id = title[1]
                continue
            if summary := cls._SUMMARY.fullmatch(line):
                count = int(summary[1])
                if len(result) != count:
                    raise ValueError(f"Found {len(result)} SAPs for {line}")
                continue
            _add_sap(result, line, service_id)

        if not result and count is None:
            raise ValueError("No SAP entries found in output")
        return result, service_id, count


def _add_sap(
    result: ShowServiceSapUsingResult, line: str, service_id: str | None
) -> None:
    port, svc, ing_qos, ing_filter, egr_qos, egr_filter, admin, oper = table_columns(
        line, (0, 32, 43, 49, 57, 63, 70, 75)
    )
    if not all((port, svc, admin, oper)) or (service_id and service_id != svc):
        raise ValueError(f"Invalid SAP row: {line}")
    entry = SapEntry(service_id=svc, admin_state=admin, oper_state=oper)
    if reported(ing_qos):
        entry["ingress_qos"] = ing_qos
    if reported(ing_filter):
        entry["ingress_filter"] = ing_filter
    if reported(egr_qos):
        entry["egress_qos"] = egr_qos
    if reported(egr_filter):
        entry["egress_filter"] = egr_filter
    port_id = canonical_interface_name(port, os=OS.NOKIA_SROS)
    add_entry(result, port_id, entry, line)
