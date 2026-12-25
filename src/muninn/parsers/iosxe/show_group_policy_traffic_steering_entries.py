"""Parse IOS-XE show group-policy traffic-steering entries output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_group_policy_traffic_steering_entries import (
        ShowGroupPolicyTrafficSteeringEntriesResultWithNulls,
    )

PeerSgt = Annotated[str, SchemaDoc("Peer security group tag, including its suffix.")]


class Elements(TypedDict):
    """Element mask and the flags listed under it."""

    mask: NotRequired[str]
    flags: NotRequired[list[str]]


class Policy(TypedDict):
    """Policy pointer and flag in hexadecimal."""

    pointer: NotRequired[str]
    policy_flag: NotRequired[str]


class Entry(TypedDict):
    """Traffic steering state for one peer."""

    peer_name: NotRequired[str]
    state: NotRequired[str]
    last_refresh: NotRequired[str]
    requested_elements: NotRequired[Elements]
    received_elements: NotRequired[Elements]
    installed_elements: NotRequired[Elements]
    received_peer_policy: NotRequired[Policy]
    installed_peer_policy: NotRequired[Policy]
    staled_peer_policy: NotRequired[Policy]
    installed_sgt_policy: NotRequired[Policy]
    sgt_policy_last_refresh: NotRequired[str]
    sgt_policy_refresh_time: NotRequired[int]
    policy_expires_in: NotRequired[str]
    policy_refreshes_in: NotRequired[str]
    refresh_timer: NotRequired[str]
    retry_timer: NotRequired[str]
    status: NotRequired[str]


class ShowGroupPolicyTrafficSteeringEntriesResult(TypedDict):
    """Traffic steering entries keyed by peer SGT."""

    entries: dict[PeerSgt, Entry]


def _elements(lines: Lines, label: str) -> Elements | None:
    row = lines.take(label + r"_elements\s*=\s*(.+)")
    if not row:
        return None
    elements = Elements()
    if has_value(row[1]):
        elements["mask"] = row[1]
    while flag := lines.take(r"POLICY_\S+"):
        elements.setdefault("flags", []).append(flag[0])
    return elements


def _policy(lines: Lines, label: str) -> Policy | None:
    if row := lines.take(label + r" policy\s+\((\S+)\), policy_flag = (\S+)"):
        policy = Policy()
        if has_value(row[1]):
            policy["pointer"] = row[1]
        if has_value(row[2]):
            policy["policy_flag"] = row[2]
        return policy
    return None


def _read_policies(lines: Lines, entry: Entry) -> None:
    if received := _policy(lines, "Received peer"):
        entry["received_peer_policy"] = received
    if installed := _policy(lines, "Installed peer"):
        entry["installed_peer_policy"] = installed
    if staled := _policy(lines, "Staled peer"):
        entry["staled_peer_policy"] = staled
    if sgt := _policy(lines, "Installed sgt"):
        entry["installed_sgt_policy"] = sgt
    if refreshed := lines.value(r"SGT\s+policy last refresh\s*=\s*(.+)"):
        entry["sgt_policy_last_refresh"] = refreshed
    if (time := lines.number(r"SGT policy refresh time\s*=\s*(.+)")) is not None:
        entry["sgt_policy_refresh_time"] = time
    if expires := lines.value(r"Policy expires in\s+(\S+) \(dd:hr:mm:sec\)"):
        entry["policy_expires_in"] = expires
    if refreshes := lines.value(r"Policy refreshes in\s+(\S+) \(dd:hr:mm:sec\)"):
        entry["policy_refreshes_in"] = refreshes


def _entry(lines: Lines, name: str | None) -> Entry:
    entry = Entry()
    if state := lines.value(r"Entry State\s*=\s*(.+)"):
        entry["state"] = state
    if name:
        entry["peer_name"] = name
    if last := lines.value(r"Entry last refresh\s*=\s*(.+)"):
        entry["last_refresh"] = last
    if requested := _elements(lines, "Requested"):
        entry["requested_elements"] = requested
    if received := _elements(lines, "Received"):
        entry["received_elements"] = received
    if installed := _elements(lines, "Installed"):
        entry["installed_elements"] = installed
    _read_policies(lines, entry)
    if refresh := lines.value(r"Refresh_timer\s*=\s*(.+)"):
        entry["refresh_timer"] = refresh
    if retry := lines.value(r"Retry_timer\s*=\s*(.+)"):
        entry["retry_timer"] = retry
    if status := lines.value(r"Entry status\s*=\s*(.+)"):
        entry["status"] = status
    return entry


@register(OS.CISCO_IOSXE, "show group-policy traffic-steering entries")
class ShowGroupPolicyTrafficSteeringEntriesParser(
    BaseParser[
        ShowGroupPolicyTrafficSteeringEntriesResult,
        "ShowGroupPolicyTrafficSteeringEntriesResultWithNulls",
    ]
):
    """Parse show group-policy traffic-steering entries output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowGroupPolicyTrafficSteeringEntriesResult:
        """Read the reported group-policy traffic-steering entries data."""
        lines = Lines(command_body(output, cls.command))
        lines.expect("Group-policy traffic-steering Entries Info")
        lines.expect("=+")
        entries: dict[str, Entry] = {}
        while lines.rows:
            name = lines.value(r"Peer name\s*=\s*(.+)")
            peer = lines.expect(r"Peer SGT\s*=\s*(\S+)")
            add(entries, peer[1], _entry(lines, name), peer[0])
        if not entries:
            raise ValueError("Missing peer entries")
        return ShowGroupPolicyTrafficSteeringEntriesResult(entries=entries)
