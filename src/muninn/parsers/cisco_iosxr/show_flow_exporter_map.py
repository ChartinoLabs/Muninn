"""Parse IOS XR show flow exporter-map <map>."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._flow import fields as _fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_flow_exporter_map import (
        ShowFlowExporterMapResultWithNulls,
    )

ExporterName = Annotated[str, SchemaDoc("Flow exporter name.")]


class ExporterMap(TypedDict, total=False):
    """Effective collector settings, including the resolved source."""

    source_address: str
    destination: str
    source_interface: str
    transport: str
    port: int
    version: str
    dscp: int
    data_timeout_seconds: int


def _exporter(block: str) -> ExporterMap:
    fields: ExporterMap = {}
    for key, value in _fields(block):
        match key:
            case "DestinationIpAddr":
                fields["destination"] = value
            case "SourceIpAddr":
                fields["source_address"] = value
            case "SourceIfName":
                fields["source_interface"] = value
            case "TransportProtocol":
                fields["transport"] = value
            case "TransportDestPort":
                fields["port"] = int(value)
            case "DSCP":
                fields["dscp"] = int(value)
            case "Export Version":
                fields["version"] = value
            case "Data Template Timeout":
                fields["data_timeout_seconds"] = int(value.split()[0])
    return fields


@register(OS.CISCO_IOSXR, "show flow exporter-map")
@register(OS.CISCO_IOSXR, r"show flow exporter-map (?P<map>\S+)")
class ShowFlowExporterMapParser(
    BaseParser[dict[ExporterName, ExporterMap], "ShowFlowExporterMapResultWithNulls"]
):
    """Read effective collector settings and source addresses."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> dict[ExporterName, ExporterMap]:
        """Read effective collector settings and source addresses."""
        result: dict[str, ExporterMap] = {}
        for block in re.split(r"(?m)(?=^Flow Exporter Map\s*:)", output):
            match = re.match(r"Flow Exporter Map\s*:\s*(\S+)", block)
            if match and (item := _exporter(block)):
                if match[1] in result:
                    raise ValueError("Duplicate exporter map")
                result[match[1]] = item
        if not result:
            raise ValueError("No exporter maps")
        return result
