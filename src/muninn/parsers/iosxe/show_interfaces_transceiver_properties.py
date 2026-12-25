"""Parse IOS-XE 'show interfaces transceiver properties' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._switching import interface_key
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_transceiver_properties import (
        ShowInterfacesTransceiverPropertiesResultWithNulls,
    )

_NAME = rf"Name\s*:\s*({INTERFACE_NAME})"
_FIELDS = {
    "Administrative Speed": "administrative_speed",
    "Administrative Duplex": "administrative_duplex",
    "Administrative Auto-MDIX": "administrative_auto_mdix",
    "Administrative Power Inline": "administrative_power_inline",
    "Operational Speed": "operational_speed",
    "Operational Duplex": "operational_duplex",
    "Operational Auto-MDIX": "operational_auto_mdix",
    "Media Type": "media_type",
    "Max Allocated Power": "max_allocated_power",
    "Transceiver Max Power": "transceiver_max_power",
}


class TransceiverProperties(TypedDict, total=False):
    """Administrative and operational settings, media, and power limits."""

    administrative_speed: str
    administrative_duplex: str
    administrative_auto_mdix: str
    administrative_power_inline: str
    operational_speed: str
    operational_duplex: str
    operational_auto_mdix: str
    media_type: str
    max_allocated_power: str
    transceiver_max_power: str


class ShowInterfacesTransceiverPropertiesResult(TypedDict):
    """Transceiver properties keyed by interface name."""

    interfaces: dict[InterfaceName, TransceiverProperties]


@register(OS.CISCO_IOSXE, "show interfaces transceiver properties")
class ShowInterfacesTransceiverPropertiesParser(
    BaseParser[
        ShowInterfacesTransceiverPropertiesResult,
        "ShowInterfacesTransceiverPropertiesResultWithNulls",
    ]
):
    """Parse 'show interfaces transceiver properties' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesTransceiverPropertiesResult:
        """Group the reported properties under each Name heading."""
        interfaces: dict[str, TransceiverProperties] = {}
        for header, rows in blocks(cli_lines(output), _NAME):
            name = interface_key(header, interfaces)
            if not rows:
                raise ValueError(f"Missing transceiver properties: {header[0]}")
            values: dict[str, str] = {}
            for row in rows:
                label, sep, value = row.partition(":")
                key = _FIELDS.get(" ".join(label.split()))
                if not sep or not key:
                    raise ValueError(f"Invalid transceiver property: {row}")
                add(values, key, value.strip(), row)
            interfaces[name] = cast(
                TransceiverProperties,
                {k: v for k, v in values.items() if not is_unset(v)},
            )
        if not interfaces:
            raise ValueError("Missing transceiver properties")
        return {"interfaces": interfaces}
