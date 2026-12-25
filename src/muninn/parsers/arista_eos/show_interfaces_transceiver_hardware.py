"""Parser for 'show interfaces transceiver hardware' on Arista EOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, labeled_fields, populated
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.show_interfaces_transceiver_hardware import (
        ShowInterfacesTransceiverHardwareResultWithNulls,
    )


class TransceiverEntry(TypedDict):
    """Media, module presence, and power ratings for one port."""

    media_type: NotRequired[str]
    detected_media_type: NotRequired[str]
    module_presence: NotRequired[str]
    maximum_module_power_w: NotRequired[float]
    maximum_slot_power_w: NotRequired[float]
    wavelength_nm: NotRequired[float]


class ShowInterfacesTransceiverHardwareResult(TypedDict):
    """Transceiver hardware by port."""

    interfaces: dict[InterfaceName, TransceiverEntry]


def _measurement(label: str, value: str) -> float:
    try:
        return float(value)
    except ValueError as exc:
        raise ValueError(f"Invalid measurement: {label}: {value}") from exc


def _transceiver(lines: list[str]) -> TransceiverEntry:
    fields = labeled_fields(
        lines,
        {
            "Media type",
            "Detected media type",
            "Module presence",
            "Maximum module power (W)",
            "Maximum slot power (W)",
            "Wavelength (nm)",
        },
    )
    entry: TransceiverEntry = {}
    if value := fields.get("Media type"):
        entry["media_type"] = value
    if value := fields.get("Detected media type"):
        entry["detected_media_type"] = value
    if value := fields.get("Module presence"):
        entry["module_presence"] = value
    if value := fields.get("Maximum module power (W)"):
        entry["maximum_module_power_w"] = _measurement(
            "Maximum module power (W)", value
        )
    if value := fields.get("Maximum slot power (W)"):
        entry["maximum_slot_power_w"] = _measurement("Maximum slot power (W)", value)
    if value := fields.get("Wavelength (nm)"):
        entry["wavelength_nm"] = _measurement("Wavelength (nm)", value)
    return entry


@register(OS.ARISTA_EOS, "show interfaces transceiver hardware")
class ShowInterfacesTransceiverHardwareParser(
    BaseParser[
        ShowInterfacesTransceiverHardwareResult,
        "ShowInterfacesTransceiverHardwareResultWithNulls",
    ]
):
    """Parse EOS transceiver hardware blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesTransceiverHardwareResult:
        """Collect the lines following each port name."""
        ports: dict[str, list[str]] = {}
        current = None
        for raw in cli_lines(output, cls.command):
            line = raw.strip()
            if line.startswith("Name:"):
                name = canonical_interface_name(line[5:].strip(), os=OS.ARISTA_EOS)
                if not populated(name) or len(name.split()) != 1 or name in ports:
                    raise ValueError(f"Invalid or duplicate interface: {line}")
                current = ports[name] = []
            elif current is not None:
                current.append(line)
            else:
                raise ValueError(f"Missing interface before: {line}")
        if not ports:
            raise ValueError("No transceiver hardware found")
        return {
            "interfaces": {port: _transceiver(lines) for port, lines in ports.items()}
        }
