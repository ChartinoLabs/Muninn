"""Parse IOS-XE show flow exporter output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_flow_exporter import ShowFlowExporterResultWithNulls

ExporterName = Annotated[str, SchemaDoc("Flow exporter name.")]


class Exporter(TypedDict):
    """Exporter and transport configuration."""

    description: NotRequired[str]
    export_protocol: NotRequired[str]
    destination_type: NotRequired[str]
    destination_ip_address: NotRequired[str]
    source_ip_address: NotRequired[str]
    source_interface: NotRequired[str]
    transport_protocol: NotRequired[str]
    destination_port: NotRequired[int]
    source_port: NotRequired[int]
    dscp: NotRequired[str]
    ttl: NotRequired[int]
    output_features: NotRequired[str]


class ShowFlowExporterResult(TypedDict):
    """Exporters by name."""

    exporters: dict[ExporterName, Exporter]


_LABELS: dict[str, str] = {
    name: name.lower().replace(" ", "_")
    for name in (
        "Description",
        "Export protocol",
        "Destination type",
        "Destination IP address",
        "Source IP address",
        "Source Interface",
        "Transport Protocol",
        "Destination Port",
        "Source Port",
        "DSCP",
        "TTL",
        "Output Features",
    )
}


@register(OS.CISCO_IOSXE, r"show flow exporter")
class ShowFlowExporterParser(
    BaseParser[ShowFlowExporterResult, "ShowFlowExporterResultWithNulls"]
):
    """Parse flow exporter data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFlowExporterResult:
        """Extract the reported values."""
        exporters: dict[str, Exporter] = {}
        blocks = re.split(r"(?m)^[ \t]*Flow Exporter ", output)
        for block in blocks[1:]:
            header, *lines = block.splitlines()
            name = header.strip().removesuffix(":")
            fields = read_fields(
                lines, _LABELS, {"destination_port", "source_port", "ttl"}
            )
            if not name or name in exporters or not fields:
                raise ValueError(f"Invalid flow exporter {header}")
            exporters[name] = cast(Exporter, fields)
        if not exporters:
            raise ValueError("No flow exporters")
        return ShowFlowExporterResult(exporters=exporters)
