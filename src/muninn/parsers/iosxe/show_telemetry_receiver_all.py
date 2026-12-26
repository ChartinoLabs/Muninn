"""Parse the IOS-XE telemetry receiver table."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import UNSET
from ._fields import add, report_cells
from .show_telemetry_receiver_name import ReceiverName, receiver_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_receiver_all import (
        ShowTelemetryReceiverAllResultWithNulls,
    )


class Receiver(TypedDict):
    """Receiver settings with the reported validation message."""

    type: str
    profile: NotRequired[str]
    state: str
    explanation: NotRequired[str]
    status: NotRequired[str]


class ShowTelemetryReceiverAllResult(TypedDict):
    """Telemetry receivers by name."""

    receivers: dict[ReceiverName, Receiver]


def _receiver(line: str, header: str) -> tuple[str, Receiver]:
    starts = [header.index(word) for word in header.split()]
    name, kind, profile, state, message = report_cells(line, starts)
    if not name or not kind or not state or " " in name:
        raise ValueError(f"Invalid telemetry receiver: {line}")
    entry = Receiver(type=kind, state=state)
    if profile and profile.casefold() not in UNSET:
        entry["profile"] = profile
    if message and message.casefold() not in UNSET:
        if header.endswith("Status"):
            entry["status"] = message
        else:
            entry["explanation"] = message
    return name, entry


@register(OS.CISCO_IOSXE, "show telemetry receiver all")
class ShowTelemetryReceiverAllParser(
    BaseParser[
        ShowTelemetryReceiverAllResult, "ShowTelemetryReceiverAllResultWithNulls"
    ]
):
    """Parse the IOS-XE telemetry receiver table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryReceiverAllResult:
        """Use column positions to distinguish a blank profile from a multiword type."""
        lines = receiver_lines(output)
        if not lines or lines.pop(0) != "Telemetry receivers":
            raise ValueError("Missing receiver table")
        if not lines or not re.fullmatch(
            r"Name\s+Type\s+Profile\s+State\s+(Explanation|Status)", lines[0]
        ):
            raise ValueError(f"Invalid receiver header: {lines[:1]}")
        header = lines.pop(0)
        result = ShowTelemetryReceiverAllResult(receivers={})
        for line in lines:
            if SEPARATOR_DASH_RE.fullmatch(line):
                continue
            name, entry = _receiver(line, header)
            add(result["receivers"], name, entry, line)
        if not result["receivers"]:
            raise ValueError("Missing receiver rows")
        return result
