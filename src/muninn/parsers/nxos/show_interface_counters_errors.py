"""Parse NX-OS 'show interface counters errors' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._interface_counters import counter_rows
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_interface_counters_errors import (
        ShowInterfaceCountersErrorsResultWithNulls,
    )

ErrorCounter = Annotated[str, SchemaDoc("Error counter name, such as fcs_err.")]


class ShowInterfaceCountersErrorsResult(TypedDict):
    """Error counts by port and counter name."""

    interfaces: dict[InterfaceName, dict[ErrorCounter, int]]


_HEADERS = {
    "Align-Err FCS-Err Xmit-Err Rcv-Err UnderSize OutDiscards": (
        "align_err",
        "fcs_err",
        "xmit_err",
        "rcv_err",
        "undersize",
        "out_discards",
    ),
    "Single-Col Multi-Col Late-Col Exces-Col Carri-Sen Runts": (
        "single_col",
        "multi_col",
        "late_col",
        "excess_col",
        "carri_sen",
        "runts",
    ),
    "Giants SQETest-Err Deferred-Tx IntMacTx-Er IntMacRx-Er Symbol-Err": (
        "giants",
        "sqe_test_err",
        "deferred_tx",
        "int_mac_tx_err",
        "int_mac_rx_err",
        "symbol_err",
    ),
    "InDiscards": ("in_discards",),
    "Stomped-CRC": ("stomped_crc",),
}


@register(
    OS.CISCO_NXOS,
    rf"show interface (?P<interface>(?!.*[|]){INTERFACE_ARGUMENT}) counters errors",
    doc_template="show interface <interface> counters errors",
)
@register(OS.CISCO_NXOS, "show interface counters errors")
class ShowInterfaceCountersErrorsParser(
    BaseParser[
        ShowInterfaceCountersErrorsResult, "ShowInterfaceCountersErrorsResultWithNulls"
    ]
):
    """Parse 'show interface counters errors'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceCountersErrorsResult:
        """Read the CLI output."""
        interfaces: dict[str, dict[str, int]] = {}
        for name, counters in counter_rows(output, _HEADERS):
            interfaces.setdefault(name, {}).update(counters)
        return {"interfaces": interfaces}
