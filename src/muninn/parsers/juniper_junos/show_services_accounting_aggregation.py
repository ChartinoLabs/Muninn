"""Parse extensive Junos accounting aggregation templates."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    insert,
    output_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_services_accounting_aggregation import (
        ShowServicesAccountingAggregationResultWithNulls,
    )


LabelPosition = Annotated[str, SchemaDoc("MPLS label position in the stack.")]


class FlowRecord(TypedDict):
    """One accounting record, with the fields selected by the template."""

    mpls_labels: NotRequired[dict[LabelPosition, int]]
    source_address: NotRequired[str]
    destination_address: NotRequired[str]
    top_label_address: NotRequired[str]
    source_port: NotRequired[int]
    destination_port: NotRequired[int]
    protocol: NotRequired[int | str]
    tos: NotRequired[int]
    tcp_flags: NotRequired[int]
    source_mask: NotRequired[int]
    destination_mask: NotRequired[int]
    input_snmp_interface_index: NotRequired[int]
    output_snmp_interface_index: NotRequired[int]
    start_time: NotRequired[int]
    end_time: NotRequired[int]
    packet_count: NotRequired[int]
    byte_count: NotRequired[int]


class ShowServicesAccountingAggregationResult(TypedDict):
    """Flow records in the order returned by the template."""

    flows: list[FlowRecord]


_FIELDS = {
    "Source address",
    "Destination address",
    "Top Label Address",
    "Source port",
    "Destination port",
    "Protocol",
    "TOS",
    "TCP flags",
    "Source mask",
    "Destination mask",
    "Input SNMP interface index",
    "Output SNMP interface index",
    "Start time",
    "End time",
    "Packet count",
    "Byte count",
}


def _read_field(
    record: dict[str, object], labels: dict[str, int], pair: str, line: str
) -> None:
    label, sep, raw = pair.strip().partition(":")
    raw = raw.strip()
    if not sep or not raw:
        raise ValueError(f"Invalid flow field: {line}")
    if match := re.fullmatch(r"MPLS label (\d+)", label):
        if not populated(raw):
            return
        if not raw.isdecimal():
            raise ValueError(f"Invalid MPLS label: {line}")
        insert(labels, match[1], int(raw), line)
        return
    if label not in _FIELDS:
        raise ValueError(f"Unexpected flow field: {line}")
    if not populated(raw):
        return
    key = label.lower().replace(" ", "_")
    if key.endswith("_address") or (key == "protocol" and not raw.isdecimal()):
        insert(record, key, raw, line)
    elif raw.isdecimal():
        insert(record, key, int(raw), line)
    else:
        raise ValueError(f"Invalid flow value: {line}")


@register(
    OS.JUNIPER_JUNOS,
    r"show services accounting aggregation template "
    r"template-name (?P<name>[^\s|]+) extensive",
    doc_template="show services accounting aggregation "
    "template template-name <name> extensive",
)
class ShowServicesAccountingAggregationParser(
    BaseParser[
        ShowServicesAccountingAggregationResult,
        "ShowServicesAccountingAggregationResultWithNulls",
    ]
):
    """Parse extensive accounting aggregation records."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowServicesAccountingAggregationResult:
        """Close a record at its packet and byte counts."""
        flows: list[FlowRecord] = []
        record: dict[str, object] = {}
        labels: dict[str, int] = {}
        seen: set[str] = set()
        for line in output_lines(
            output,
            r"show services accounting aggregation "
            r"template template-name \S+ extensive",
        ):
            for pair in line.split(","):
                label = pair.partition(":")[0].strip()
                if label in seen:
                    raise ValueError(f"Duplicate flow field: {line}")
                seen.add(label)
                _read_field(record, labels, pair, line)
            if "Byte count" in seen:
                if "Packet count" not in seen or not (record or labels):
                    raise ValueError(f"Incomplete flow at {line}")
                if labels:
                    record["mpls_labels"] = labels
                flows.append(cast(FlowRecord, record))
                record, labels = {}, {}
                seen.clear()
        if seen or not flows:
            raise ValueError(f"Incomplete flow at {line}")
        return {"flows": flows}
