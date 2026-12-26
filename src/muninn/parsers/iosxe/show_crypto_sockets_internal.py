"""IOS-XE secure socket counters and state machine statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import named_blocks
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_sockets_internal import (
        ShowCryptoSocketsInternalResultWithNulls,
    )

CounterName = Annotated[
    str, SchemaDoc("Socket counter label as printed, including truncation.")
]
Counters = dict[CounterName, int]


class StateMachine(TypedDict, total=False):
    """Messages and transitions with separate busy counters."""

    message_stats: Counters
    message_stats_sm_busy: Counters
    state_transition_stats: Counters
    state_transition_stats_busy: Counters


class ShowCryptoSocketsInternalResult(TypedDict, total=False):
    """Counters by secure socket subsystem."""

    messages: Counters
    listen_sm_stats: StateMachine
    conn_sm_stats: StateMachine
    sm_stats: StateMachine
    events: Counters
    ipsec_events: Counters
    ike_messages: Counters


_SECTIONS = {
    "Messages": "messages",
    "Listen SM Stats": "listen_sm_stats",
    "Conn SM Stats": "conn_sm_stats",
    "SM Stats": "sm_stats",
    "Events": "events",
    "IPSec Events": "ipsec_events",
    "IKE Messages": "ike_messages",
}
_STATS = {
    "Message Stats": "message_stats",
    "Message Stats - SM Busy": "message_stats_sm_busy",
    "State Transition Stats": "state_transition_stats",
    "State Transition Stats - Busy": "state_transition_stats_busy",
}
_CELL = rf"([^\s:]+(?: [^\s:]+)*)\s*:(?:\s*{NUMBER}|(?=\s{{2,}}|$))"
_ROW = re.compile(rf"{_CELL}(?:\s+{_CELL})?")


def _counters(rows: list[str]) -> Counters:
    if not rows:
        raise ValueError("Missing secure socket counters")
    result: Counters = {}
    seen: set[str] = set()
    for row in rows:
        if not (match := _ROW.fullmatch(row)):
            raise ValueError(f"Invalid secure socket counters: {row}")
        for index in (1, 3):
            if not (label := match[index]):
                continue
            if label in seen:
                raise ValueError(f"Duplicate socket counter: {row}")
            seen.add(label)
            if value := match[index + 1]:
                result[label] = int(value)
    return result


def _machine(rows: list[str]) -> StateMachine:
    heading = re.compile("(" + "|".join(_STATS) + ")")
    stats = {}
    for name, values in named_blocks(rows, heading).items():
        if not values or not re.fullmatch(r"=+|-+", values[0]):
            raise ValueError(f"Missing divider after {name}: {values[:1]}")
        stats[_STATS[name]] = _counters(values[1:])
    return cast(StateMachine, stats)


@register(OS.CISCO_IOSXE, "show crypto sockets internal")
class ShowCryptoSocketsInternalParser(
    BaseParser[
        ShowCryptoSocketsInternalResult, "ShowCryptoSocketsInternalResultWithNulls"
    ]
):
    """Parse secure socket messages, events, and state machine counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoSocketsInternalResult:
        """Preserve the CLI's shortened labels and capitalization."""
        lines = Lines(output, cls.command)
        result = {}
        heading = re.compile(r"Crypto Secure Socket (.+)")
        for name, rows in named_blocks(lines.rows, heading).items():
            if name not in _SECTIONS:
                raise ValueError(f"Unknown section: Crypto Secure Socket {name}")
            result[_SECTIONS[name]] = (
                _machine(rows) if name.endswith("SM Stats") else _counters(rows)
            )
        return cast(ShowCryptoSocketsInternalResult, result)
