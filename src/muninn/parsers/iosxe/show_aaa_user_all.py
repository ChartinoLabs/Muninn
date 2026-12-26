"""Parse IOS-XE show aaa user all output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_aaa_user_all import ShowAaaUserAllResultWithNulls


UserId = Annotated[str, SchemaDoc("Unique ID in the AAA user heading.")]
RecordType = Annotated[str, SchemaDoc("AAA record type, such as NET.")]
AttributeAddress = Annotated[
    str, SchemaDoc("Address at the start of an attribute row.")
]


class Attribute(TypedDict):
    """An attribute with its printed metadata and value."""

    metadata: Annotated[
        list[str], SchemaDoc("Two unlabeled columns after the address.")
    ]
    name: str
    id: NotRequired[str]
    length: NotRequired[int]
    value: NotRequired[str | int]
    hex_value: NotRequired[str]


class UserRecord(TypedDict):
    """Session and accounting flags for one record type."""

    user_name: NotRequired[str]
    session_id: NotRequired[str]
    unique_id: NotRequired[str]
    start_sent: NotRequired[int]
    stop_only: NotRequired[str]
    stop_has_been_sent: NotRequired[str]
    method_list: NotRequired[str]
    attributes: NotRequired[dict[AttributeAddress, Attribute]]


class Accounting(TypedDict):
    """Recorded events, update settings, and dynamic attributes."""

    log: NotRequired[str]
    events_recorded: NotRequired[list[str]]
    update_methods: NotRequired[list[str]]
    update_interval: NotRequired[int | str]
    outstanding_stop_records: NotRequired[int]
    dynamic_attributes: NotRequired[dict[AttributeAddress, Attribute]]


class TrafficCounts(TypedDict):
    """Traffic before or during the call."""

    bytes_in: NotRequired[int]
    bytes_out: NotRequired[int]
    packets_in: NotRequired[int]
    packets_out: NotRequired[int]


class UserInterface(TypedDict):
    """TTY, call counters, and start time."""

    tty_number: NotRequired[int]
    stop_received: NotRequired[int]
    till_call_start: NotRequired[TrafficCounts]
    till_service_up: NotRequired[TrafficCounts]
    cumulative: NotRequired[TrafficCounts]
    start_time: NotRequired[str]
    component: NotRequired[str]


class Authentication(TypedDict):
    """Authentication details."""

    service: NotRequired[str]
    type: NotRequired[str]
    method: NotRequired[str]


class General(TypedDict):
    """General session identifiers and attributes."""

    unique_id: NotRequired[str]
    session_id: NotRequired[str]
    attributes: NotRequired[dict[AttributeAddress, Attribute]]


class AaaUser(TypedDict):
    """Record types and sections reported for one AAA user."""

    in_use: bool
    types_without_data: NotRequired[list[str]]
    records: NotRequired[dict[RecordType, UserRecord]]
    accounting: NotRequired[Accounting]
    interface: NotRequired[UserInterface]
    authentication: NotRequired[Authentication]
    general: NotRequired[General]
    sections_without_data: NotRequired[list[str]]


class ShowAaaUserAllResult(TypedDict):
    """AAA users by unique ID."""

    users: dict[UserId, AaaUser]


_ATTRIBUTE = rf"([\da-fA-F]+)\s+(\S+)\s+(\S+)\s+(\S+)\({NUMBER}\)\s+{NUMBER}\s+(.+)"


def _attributes(lines: Lines) -> dict[str, Attribute]:
    attributes: dict[str, Attribute] = {}
    while row := lines.take(_ATTRIBUTE):
        attr = Attribute(metadata=[row[2], row[3]], name=row[4])
        if row[5]:
            attr["id"] = row[5]
        if row[6]:
            attr["length"] = int(row[6])
        value = row[7]
        if number := re.fullmatch(r"(\d+)\(([\da-fA-F]+)\)", value):
            attr["value"] = int(number[1])
            attr["hex_value"] = number[2]
        elif has_value(value):
            attr["value"] = (
                canonical_interface_name(value, os=OS.CISCO_IOSXE)
                if row[4] == "interface"
                else value
            )
        add(attributes, row[1], attr, row[0])
    if not attributes:
        raise ValueError(f"Missing attribute: {lines.next_line}")
    return attributes


def _flags(lines: Lines, record: UserRecord) -> None:
    if flags := lines.take(rf"Start Sent={NUMBER} Stop Only=({CELL})"):
        if flags[1]:
            record["start_sent"] = int(flags[1])
        if has_value(flags[2]):
            record["stop_only"] = flags[2]
    if sent := lines.value(r"stop_has_been_sent=(.+)"):
        record["stop_has_been_sent"] = sent


def _record(lines: Lines, user: str) -> UserRecord:
    record = UserRecord()
    if has_value(user.strip("()")):
        record["user_name"] = user
    if ids := lines.take(rf"Session Id=({CELL}) Unique Id=({CELL})"):
        if has_value(ids[1]):
            record["session_id"] = ids[1]
        if has_value(ids[2]):
            record["unique_id"] = ids[2]
    _flags(lines, record)
    if method := lines.value(r"Method List=(.+)"):
        record["method_list"] = method
    if lines.take("Attribute list:"):
        record["attributes"] = _attributes(lines)
    return record


def _items(lines: Lines) -> list[str]:
    items = []
    while item := lines.take(rf"{PLACEHOLDER}|[A-Z][A-Z0-9_-]*(?: [A-Z0-9_-]+)*"):
        if has_value(item[0]):
            items.append(item[0])
    return items


def _accounting(lines: Lines) -> Accounting:
    entry = Accounting()
    if log := lines.value(r"log=(\S+)"):
        entry["log"] = log
    if lines.take(r"Events recorded\s*:"):
        entry["events_recorded"] = _items(lines)
    if lines.take(r"update method\(s\)\s*:"):
        entry["update_methods"] = _items(lines)
    if interval := lines.value(r"update interval\s*=\s*(.+)"):
        entry["update_interval"] = int(interval) if interval.isdecimal() else interval
    if (count := lines.number(r"Outstanding Stop Records\s*:\s*(.+)")) is not None:
        entry["outstanding_stop_records"] = count
    if lines.take("Dynamic attribute list:"):
        entry["dynamic_attributes"] = _attributes(lines)
    return entry


def _counts(lines: Lines, prefix: str) -> TrafficCounts:
    counts = TrafficCounts()
    if row := lines.take(
        rf"{prefix}Bytes In = {NUMBER}\s+{prefix}Bytes Out = {NUMBER}"
    ):
        if row[1]:
            counts["bytes_in"] = int(row[1])
        if row[2]:
            counts["bytes_out"] = int(row[2])
    if row := lines.take(
        rf"{prefix}Paks\s+In = {NUMBER}\s+{prefix}Paks\s+Out = {NUMBER}"
    ):
        if row[1]:
            counts["packets_in"] = int(row[1])
        if row[2]:
            counts["packets_out"] = int(row[2])
    return counts


def _interface(lines: Lines) -> UserInterface:
    entry = UserInterface()
    if (tty := lines.number(r"TTY Num = (.+)")) is not None:
        entry["tty_number"] = tty
    if (stop := lines.number(r"Stop Received = (.+)")) is not None:
        entry["stop_received"] = stop
    if lines.take("Byte/Packet Counts till Call Start:"):
        entry["till_call_start"] = _counts(lines, "Start ")
    if lines.take("Byte/Packet Counts till Service Up:"):
        entry["till_service_up"] = _counts(lines, "Pre ")
    if lines.take(r"Cumulative Byte/Packet Counts\s*:"):
        entry["cumulative"] = _counts(lines, "")
    if start := lines.value("StartTime = (.+)"):
        entry["start_time"] = start
    if component := lines.value("Component = (.+)"):
        entry["component"] = component
    return entry


def _general(lines: Lines) -> General:
    entry = General()
    if uid := lines.value("Unique Id = (.+)"):
        entry["unique_id"] = uid
    if session := lines.value("Session Id = (.+)"):
        entry["session_id"] = session
    if lines.take("Attribute List:"):
        entry["attributes"] = _attributes(lines)
    return entry


def _no_data(lines: Lines, user: AaaUser) -> None:
    # Several sections can have the same abbreviated label (Unkn).
    while row := lines.take(r"([^:]+): No (?:data available|\1 data\.)"):
        user.setdefault("sections_without_data", []).append(row[1])


def _user(lines: Lines) -> AaaUser:
    user = AaaUser(in_use=True)
    while lines.next_line:
        if missing := lines.take("No data for type (.+)"):
            user.setdefault("types_without_data", []).append(missing[1])
        elif row := lines.take(r"([^:]+): Username=(.*)"):
            add(user.setdefault("records", {}), row[1], _record(lines, row[2]), row[0])
            lines.take("-+")
        else:
            break
    if lines.take("Accounting:"):
        user["accounting"] = _accounting(lines)
    _no_data(lines, user)
    if lines.take("Interface:"):
        user["interface"] = _interface(lines)
    if auth := lines.take(rf"Authen: service=({CELL}) type=({CELL}) method=({CELL})"):
        user["authentication"] = cast(
            Authentication,
            {
                key: value
                for key, value in zip(
                    ("service", "type", "method"), auth.groups(), strict=True
                )
                if has_value(value)
            },
        )
    _no_data(lines, user)
    if lines.take("General:"):
        user["general"] = _general(lines)
    _no_data(lines, user)
    return user


@register(OS.CISCO_IOSXE, "show aaa user all")
class ShowAaaUserAllParser(
    BaseParser[ShowAaaUserAllResult, "ShowAaaUserAllResultWithNulls"]
):
    """Parse show aaa user all on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowAaaUserAllResult:
        """Read the CLI output."""
        lines = Lines(output, "show aaa user all")
        if lines.take("=+"):
            lines.expect("(?i)Show AAA USER ALL")
            lines.expect("=+")
        result = ShowAaaUserAllResult(users={})
        while lines.next_line:
            lines.take("-+")
            heading = lines.expect(r"Unique id (\d+) is currently in use\.")
            add(result["users"], heading[1], _user(lines), heading[0])
        if not result["users"]:
            raise ValueError("Missing AAA users")
        return result
