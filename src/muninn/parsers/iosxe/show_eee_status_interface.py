"""Parse IOS-XE show eee status interface output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_eee_status_interface import (
        ShowEeeStatusInterfaceResultWithNulls,
    )


class AsicStatus(TypedDict, total=False):
    """Low power idle and link information from the ASIC."""

    rx_lpi_status: str
    tx_lpi_status: str
    link_fault_status: str
    sync_status: str


class EeeStatus(TypedDict):
    """Interface and optional ASIC status."""

    status: NotRequired[str]
    eee: NotRequired[str]
    rx_lpi_status: NotRequired[str]
    tx_lpi_status: NotRequired[str]
    wake_error_count: NotRequired[int]
    asic: NotRequired[AsicStatus]


class ShowEeeStatusInterfaceResult(TypedDict):
    """Energy Efficient Ethernet status by port."""

    interfaces: dict[InterfaceName, EeeStatus]


def _lpi(lines: Lines, fields: EeeStatus | AsicStatus) -> None:
    if rx := lines.value(r"Rx LPI Status\s*:\s*(.*)"):
        fields["rx_lpi_status"] = rx
    if tx := lines.value(r"Tx LPI Status\s*:\s*(.*)"):
        fields["tx_lpi_status"] = tx


@register(
    OS.CISCO_IOSXE,
    rf"show eee status interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show eee status interface <interface>",
)
class ShowEeeStatusInterfaceParser(
    BaseParser[ShowEeeStatusInterfaceResult, "ShowEeeStatusInterfaceResultWithNulls"]
):
    """Parse show eee status interface on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowEeeStatusInterfaceResult:
        """Keep separate LPI readings for the interface and the ASIC."""
        lines = Lines("\n".join(cli_lines(output)))
        header = lines.expect(rf"({INTERFACE_NAME}) is (.+)")
        entry = EeeStatus()
        if has_value(header[2]):
            entry["status"] = header[2]
        if eee := lines.value(r"EEE\(efficient-ethernet\):\s*(.*)"):
            entry["eee"] = eee
        _lpi(lines, entry)
        if (count := lines.number(r"Wake Error Count\s*:\s*(.*)")) is not None:
            entry["wake_error_count"] = count
        if lines.take("ASIC EEE STATUS"):
            asic = AsicStatus()
            _lpi(lines, asic)
            if fault := lines.value(r"Link Fault Status\s*:\s*(.*)"):
                asic["link_fault_status"] = fault
            if sync := lines.value(r"Sync Status\s*:\s*(.*)"):
                asic["sync_status"] = sync
            entry["asic"] = asic
        lines.finish()
        name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
        return {"interfaces": {name: entry}}
