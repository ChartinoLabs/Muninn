"""Parse IOS-XE show interfaces transceiver supported-list output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching import reported
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_transceiver_supported_list import (
        ShowInterfacesTransceiverSupportedListResultWithNulls,
    )

TransceiverType = Annotated[str, SchemaDoc("Transceiver type or part family.")]


class Support(TypedDict, total=False):
    """Minimum version when the CLI supplies one."""

    minimum_version: str


class ShowInterfacesTransceiverSupportedListResult(TypedDict):
    """Minimum Cisco part version supporting DOM for each transceiver type."""

    transceivers: dict[TransceiverType, Support]
    management_interfaces: NotRequired[
        dict[InterfaceName, dict[TransceiverType, Support]]
    ]


@register(OS.CISCO_IOSXE, "show interfaces transceiver supported-list")
class ShowInterfacesTransceiverSupportedListParser(
    BaseParser[
        ShowInterfacesTransceiverSupportedListResult,
        "ShowInterfacesTransceiverSupportedListResultWithNulls",
    ]
):
    """Parse show interfaces transceiver supported-list on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesTransceiverSupportedListResult:
        """Keep management port support separate from the main list."""
        output = re.sub(
            r"(?m)^([ \t]*\S+-\S+)[ \t]*\r?\n[ \t]{20,}(?=\S)", r"\1 ", output
        )
        lines = Lines("\n".join(cli_lines(output)))
        lines.expect(r"Transceiver Type\s+Cisco p/n min version")
        lines.expect("supporting DOM")
        lines.expect(r"-+\s+-+")
        result = ShowInterfacesTransceiverSupportedListResult(transceivers={})
        entries = result["transceivers"]
        for line in lines.rows:
            if header := re.fullmatch(
                r"Transceivers supported on management interface "
                rf"({INTERFACE_ARGUMENT}):",
                line,
            ):
                name = canonical_interface_name(
                    header[1].replace(" ", ""), os=OS.CISCO_IOSXE
                )
                entries = {}
                add(result.setdefault("management_interfaces", {}), name, entries, line)
            elif row := re.fullmatch(r"([A-Za-z0-9]+-[\w./-]+)(?:\s+(.+))?", line):
                # NONE and ALL specify which versions support DOM.
                support = Support()
                if row[2] == "NONE" or reported(row[2] or ""):
                    support["minimum_version"] = row[2]
                add(entries, row[1], support, line)
            else:
                raise ValueError(f"Invalid transceiver row: {line}")
        if not result["transceivers"]:
            raise ValueError("No transceivers found")
        return result
