"""Parser for 'show controller ethernet-controller' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controller_ethernet_controller import (
        ShowControllerEthernetControllerResultWithNulls,
    )

CounterLabel = Annotated[
    str, SchemaDoc("Counter label with a suffix such as `(2)` for repeated labels.")
]


class ControllerEthernetCounterEntry(TypedDict):
    """Numeric counter under a label key."""

    value: str


class ControllerEthernetStatistics(TypedDict):
    """Per-column counters keyed by CLI label.

    Labels are unique keys; if the device repeats a label in the same column,
    later keys are suffixed `` (2)``, `` (3)``, …
    """

    transmit: dict[CounterLabel, ControllerEthernetCounterEntry]
    receive: dict[CounterLabel, ControllerEthernetCounterEntry]


class ShowControllerEthernetControllerResult(TypedDict):
    """Schema for 'show controller ethernet-controller' parsed output."""

    interface: str
    statistics: ControllerEthernetStatistics
    last_update: NotRequired[str]


_IF_RE = re.compile(
    r"^Transmit\s+(\S+)\s+Receive\s*$",
    re.I,
)
_LAST_RE = re.compile(r"^LAST UPDATE\s+(.+)$", re.I)
# Two columns separated by wide padding; labels may contain single spaces
# (e.g. "Total bytes", "65 to 127 byte frames").
_STAT_ROW_FULL_RE = re.compile(
    r"^\s*(\d+)\s+(.+?)\s{2,}(\d+)\s+(.+)$",
)
# Continuation lines with only the transmit column (e.g. collision sub-counts).
_STAT_ROW_TX_ONLY_RE = re.compile(r"^\s*(\d+)\s+(.+)$")


def _unique_label_key(d: dict[str, ControllerEthernetCounterEntry], label: str) -> str:
    """Return a key not already present in ``d`` (suffix duplicate labels)."""
    if label not in d:
        return label
    n = 2
    while f"{label} ({n})" in d:
        n += 1
    return f"{label} ({n})"


def _parse_controller_ethernet(output: str) -> ShowControllerEthernetControllerResult:
    lines = output.splitlines()
    interface = ""
    transmit: dict[str, ControllerEthernetCounterEntry] = {}
    receive: dict[str, ControllerEthernetCounterEntry] = {}
    last_update = None
    for line in lines:
        s = line.rstrip()
        if not s.strip():
            continue
        im = _IF_RE.match(s.strip())
        if im:
            interface = im.group(1)
            continue
        lm = _LAST_RE.match(s.strip())
        if lm:
            last_update = lm.group(1).strip()
            continue
        m = _STAT_ROW_FULL_RE.match(s)
        if m:
            tx_label = m.group(2).strip()
            rx_label = m.group(4).strip()
            tx_key = _unique_label_key(transmit, tx_label)
            rx_key = _unique_label_key(receive, rx_label)
            transmit[tx_key] = ControllerEthernetCounterEntry(value=m.group(1))
            receive[rx_key] = ControllerEthernetCounterEntry(value=m.group(3))
            continue
        m = _STAT_ROW_TX_ONLY_RE.match(s)
        if m:
            tx_label = m.group(2).strip()
            tx_key = _unique_label_key(transmit, tx_label)
            transmit[tx_key] = ControllerEthernetCounterEntry(value=m.group(1))
            continue
    if not interface:
        msg = "Ethernet controller interface not found"
        raise ValueError(msg)
    result = ShowControllerEthernetControllerResult(
        interface=interface,
        statistics=ControllerEthernetStatistics(transmit=transmit, receive=receive),
    )
    if last_update is not None:
        result["last_update"] = last_update
    return result


@register(OS.CISCO_IOSXE, "show controller ethernet-controller")
class ShowControllerEthernetControllerParser(
    BaseParser[
        ShowControllerEthernetControllerResult,
        "ShowControllerEthernetControllerResultWithNulls",
    ]
):
    """Parser for 'show controller ethernet-controller' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllerEthernetControllerResult:
        """Parse 'show controller ethernet-controller' output."""
        return _parse_controller_ethernet(output)
