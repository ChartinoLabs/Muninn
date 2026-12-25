"""Parse IOS-XE 'show flowcontrol interface <interface>' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import columns, interface_key, reported, table_rows
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_flowcontrol_interface import (
        ShowFlowcontrolInterfaceResultWithNulls,
    )


_COLUMNS = "admin oper admin oper"
_HEADINGS = ("Port Send FlowControl Receive FlowControl RxPause TxPause", _COLUMNS)
_PORT = re.compile(rf"({INTERFACE_NAME})(?:\s+(.+))?")
_COUNTERS = ("rx_pause", "tx_pause")
_CURRENT = ("send_admin", "send_oper", "receive_admin", "receive_oper", *_COUNTERS)
_LEGACY = ("send", "receive", *_COUNTERS)


class FlowControl(TypedDict, total=False):
    """Send and receive settings, split by admin and oper where labeled."""

    send: str
    receive: str
    send_admin: str
    send_oper: str
    receive_admin: str
    receive_oper: str
    rx_pause: int
    tx_pause: int


class ShowFlowcontrolInterfaceResult(TypedDict):
    """Parsed 'show flowcontrol interface <interface>' output."""

    interfaces: dict[InterfaceName, FlowControl]


@register(
    OS.CISCO_IOSXE,
    rf"show interfaces (?P<interface>{INTERFACE_ARGUMENT}) flowcontrol",
    doc_template="show interfaces <interface> flowcontrol",
)
@register(
    OS.CISCO_IOSXE,
    rf"show flowcontrol interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show flowcontrol interface <interface>",
)
class ShowFlowcontrolInterfaceParser(
    BaseParser[
        ShowFlowcontrolInterfaceResult, "ShowFlowcontrolInterfaceResultWithNulls"
    ]
):
    """Parse 'show flowcontrol interface <interface>' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFlowcontrolInterfaceResult:
        """Use the subheadings to distinguish split and single settings."""
        interfaces: dict[str, FlowControl] = {}
        split = any(" ".join(line.split()) == _COLUMNS for line in output.splitlines())
        keys = _CURRENT if split else _LEGACY
        starts = (0, 14, 23, 32, 41, 53, 61) if split else (0, 14, 32, 53, 61)
        for match in table_rows(output, _HEADINGS, _PORT):
            name = interface_key(match, interfaces)
            entry: dict[str, str | int] = {}
            values = match[0].split()[1:]
            if len(values) != len(keys):
                values = columns(match[0], starts)[1:]
            for key, value in zip(keys, values, strict=True):
                if not reported(value):
                    continue
                if key in _COUNTERS:
                    if not value.isdecimal():
                        raise ValueError(f"Invalid pause count: {match[0]}")
                    entry[key] = int(value)
                else:
                    entry[key] = value
            interfaces[name] = cast(FlowControl, entry)
        if not interfaces:
            raise ValueError("No flow control rows found")
        return {"interfaces": interfaces}
