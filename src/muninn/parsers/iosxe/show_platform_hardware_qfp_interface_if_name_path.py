"""Parse IOS-XE QFP interface hardware paths."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_interface_if_name_path import (
        ShowQfpInterfacePathResultWithNulls,
    )


class RemapEntry(TypedDict, total=False):
    """Ingress remap table entry."""

    valid_flag: int
    baf_port: int
    input_uidb: int


class EsiLayer(TypedDict, total=False):
    """Ingress table entry and egress hardware path."""

    ingress_remap_table_entry: RemapEntry
    egress_esi_channel: str
    egress_baf_header: str


class ShowQfpInterfacePathResult(TypedDict):
    """Hardware path information at the ESI layer."""

    esi_layer: EsiLayer


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp (?P<status>\w+) interface if-name "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) path",
    doc_template=(
        "show platform hardware qfp <status> interface if-name <interface> path"
    ),
)
class ShowQfpInterfacePathParser(
    BaseParser[ShowQfpInterfacePathResult, "ShowQfpInterfacePathResultWithNulls"]
):
    """Parse QFP interface hardware paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpInterfacePathResult:
        """Read QFP interface hardware paths."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("Hardware Path Information:")
        lines.expect("ESI Layer:")
        layer = EsiLayer()
        if lines.take("Ingress Path Information:") and lines.take("Remap table entry:"):
            entry = RemapEntry()
            if (valid := lines.number(r"Valid flag (.+)")) is not None:
                entry["valid_flag"] = valid
            if (port := lines.number(r"BAF Port (.+)")) is not None:
                entry["baf_port"] = port
            if (uidb := lines.number(r"Input uIDB (.+)")) is not None:
                entry["input_uidb"] = uidb
            if entry:
                layer["ingress_remap_table_entry"] = entry
        if lines.take("Egress Path Information:"):
            if channel := lines.value(r"ESI channel (.+)"):
                layer["egress_esi_channel"] = channel
            if header := lines.value(r"BAF header (.+)"):
                layer["egress_baf_header"] = header
        lines.finish()
        if not layer:
            raise ValueError("Missing ESI path data")
        return {"esi_layer": layer}
