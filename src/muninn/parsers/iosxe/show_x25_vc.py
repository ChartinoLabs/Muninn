"""Parse show x25 vc on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._crypto_stats import counters
from muninn.parsers.iosxe._fields import add, number_fields
from muninn.parsers.iosxe._security import NUMBER, Lines, is_reported
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_x25_vc import ShowX25VcResultWithNulls

CircuitId = Annotated[str, SchemaDoc("Virtual circuit number.")]


class Pair(TypedDict, total=False):
    """Input and output values."""

    input: int
    output: int


class Circuit(TypedDict):
    """X.25 circuit state, parameters, and counters."""

    type: str
    state: str
    started: NotRequired[str]
    last_input: NotRequired[str]
    last_output: NotRequired[str]
    address: NotRequired[str]
    protocol: NotRequired[str]
    protocol_address: NotRequired[str]
    call_pid: NotRequired[str]
    data_pid: NotRequired[str]
    window_size: NotRequired[Pair]
    packet_size: NotRequired[Pair]
    ps: NotRequired[int]
    pr: NotRequired[int]
    ack: NotRequired[int]
    remote_pr: NotRequired[int]
    rcnt: NotRequired[int]
    rnr: NotRequired[str]
    pd_state_timeouts: NotRequired[int]
    timer_seconds: NotRequired[int]
    data_bytes: NotRequired[Pair]
    packets: NotRequired[Pair]
    resets: NotRequired[Pair]
    rnrs: NotRequired[Pair]
    rejs: NotRequired[Pair]
    ints: NotRequired[Pair]


class ShowX25VcResult(TypedDict):
    """Circuits for each interface."""

    interfaces: dict[InterfaceName, dict[CircuitId, Circuit]]


def _pair(first: str | None, second: str | None) -> Pair:
    return cast(Pair, counters(("input", "output"), (first, second)))


def _traffic(lines: Lines, entry: Circuit) -> None:
    if row := lines.take(
        rf"PS: {NUMBER}\s+PR: {NUMBER}\s+ACK: {NUMBER}\s+Remote PR: {NUMBER}"
        rf"\s+RCNT: {NUMBER}\s+RNR: (\S+)"
    ):
        cast(dict, entry).update(
            counters(("ps", "pr", "ack", "remote_pr", "rcnt"), row.groups()[:5])
        )
        if is_reported(row[6]):
            entry["rnr"] = row[6]
    if row := lines.take(rf"P/D state timeouts: {NUMBER}\s+timer \(secs\): {NUMBER}"):
        cast(dict, entry).update(
            number_fields(row, "pd_state_timeouts", "timer_seconds")
        )
    labels = ("data bytes", "packets", "Resets", "RNRs", "REJs", "INTs")
    if row := lines.take(" ".join(f"{label} {NUMBER}/{NUMBER}" for label in labels)):
        for i, label in enumerate(labels):
            pair = _pair(row[2 * i + 1], row[2 * i + 2])
            if pair:
                cast(dict, entry)[label.lower().replace(" ", "_")] = pair


def _circuit(lines: Lines, header: re.Match[str]) -> Circuit:
    entry = Circuit(type=header[1], state=header[3])
    if row := lines.take(r"Started (\S+), last input (\S+), output (\S+)"):
        for key, value in zip(
            ("started", "last_input", "last_output"), row.groups(), strict=True
        ):
            if is_reported(value):
                cast(dict, entry)[key] = value
    if row := lines.take(r"Connects (\S+) <-> (\S+) (\S+)"):
        entry.update(address=row[1], protocol=row[2], protocol_address=row[3])
    if row := lines.take(r"Call PID (\S+), Data PID (\S+)"):
        if is_reported(row[1]):
            entry["call_pid"] = row[1]
        if is_reported(row[2]):
            entry["data_pid"] = row[2]
    for label, key in (("Window", "window_size"), ("Packet", "packet_size")):
        row = lines.take(rf"{label} size input: {NUMBER}, output: {NUMBER}")
        if row and (pair := _pair(row[1], row[2])):
            cast(dict, entry)[key] = pair
    _traffic(lines, entry)
    return entry


@register(OS.CISCO_IOSXE, "show x25 vc")
class ShowX25VcParser(BaseParser[ShowX25VcResult, "ShowX25VcResultWithNulls"]):
    """Parse show x25 vc on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowX25VcResult:
        """Group virtual circuits by interface and circuit number."""
        lines = Lines(output, cls.command)
        interfaces: dict[str, dict[str, Circuit]] = {}
        while lines.rows:
            header = lines.expect(r"(\S+) (\d+),\s+State: (.+),\s+Interface: (\S+)")
            interface = canonical_interface_name(header[4], os=cls.os)
            add(
                interfaces.setdefault(interface, {}),
                header[2],
                _circuit(lines, header),
                header[0],
            )
        return {"interfaces": interfaces}
