"""Authentication and access session details on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_authentication_sessions_method_details import (
    CommonSessionId,
    MethodEntry,
    SessionEntry,
)
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_filtered_session_details import (
        ShowFilteredSessionDetailsResultWithNulls,
    )


class FilteredSessionEntry(SessionEntry):
    """Session details including database identifiers and access policies."""

    aaa_uid: NotRequired[str]
    vlan_id: NotRequired[int]
    local_policy_url_redirect_acls: NotRequired[list[str]]
    local_policy_preauth_acls: NotRequired[list[str]]
    server_policy_filter_id: NotRequired[str]


ShowFilteredSessionDetailsResult = dict[
    InterfaceName, dict[CommonSessionId, FilteredSessionEntry]
]


_FIELDS = {
    "IIF-ID": "iif_id",
    "MAC Address": "mac_address",
    "IPv4 Address": "ipv4_address",
    "User-Name": "user_name",
    "Device-type": "device_type",
    "Device-name": "device_name",
    "Status": "status",
    "Domain": "domain",
    "Oper host mode": "oper_host_mode",
    "Oper control dir": "oper_control_dir",
    "Timeout action": "timeout_action",
    "Common Session ID": "common_session_id",
    "Acct Session ID": "acct_session_id",
    "Handle": "handle",
    "Current Policy": "current_policy",
    "AAA UID": "aaa_uid",
}
_TIMERS = {
    "Session timeout": (
        "session_timeout",
        "session_timeout_remaining",
        "session_timeout_source",
    ),
    "Acct update timeout": (
        "acct_update_timeout",
        "acct_update_remaining",
        "acct_update_source",
    ),
    "Restart timeout": ("restart_timeout_seconds", "restart_remaining_seconds", None),
    "Unauth timeout": ("unauth_timeout_seconds", "unauth_remaining_seconds", None),
}
_POLICIES = {
    "Local Policies:": "local_policy",
    "Server Policies:": "server_policy",
    "Resultant Policies:": "resultant_policy",
}
_POLICY_FIELDS = {
    "VN Value": "vn",
    "Interface Template": "template",
    "ACS ACL": "acs_acl",
    "Security Status": "security_status",
    "Security Policy": "security",
    "Filter-ID": "filter_id",
}
_ACLS = {
    "URL Redirect ACL": "local_policy_url_redirect_acls",
    "Preauth ACL": "local_policy_preauth_acls",
}
_METHOD_HEADER = "Method status list:"


def _timer(line: str, label: str, value: str, entry: dict) -> None:
    key, remaining, source = _TIMERS[label]
    seconds = rf"(?:(\d+)s|{PLACEHOLDER}s?)"
    timer = re.fullmatch(
        rf"{seconds}(?:\s+\(([^)]+)\))?,\s+Remaining:\s+{seconds}", value
    )
    if not timer or bool(source) != bool(timer[2]):
        raise ValueError(f"Invalid session timer: {line}")
    if timer[1]:
        add(entry, key, int(timer[1]), line)
    if source and has_value(timer[2]):
        add(entry, source, timer[2], line)
    if timer[3]:
        add(entry, remaining, int(timer[3]), line)


def _session_lines(block: str) -> Lines:
    """Only aligned continuations belong to a Blocked On reason list."""
    rows = []
    column = None
    for raw in block.expandtabs().splitlines():
        line = raw.strip()
        if reason := re.fullmatch(r"\s*Blocked On:\s+(.+)", raw):
            column = reason.start(1)
        elif (
            column is not None
            and line
            and ":" not in line
            and len(raw) - len(raw.lstrip()) == column
        ):
            rows[-1] += "\n" + line
            continue
        else:
            column = None
        if line:
            rows.append(line)
    lines = Lines("")
    lines.rows.extend(rows)
    return lines


def _read_field(lines: Lines, entry: dict) -> None:
    row = lines.expect(r"(?s)([^:]+):\s+(.+)")
    line, label, value = row[0], row[1], row[2]
    if (
        label not in _FIELDS
        and label not in _TIMERS
        and label not in {"IPv6 Address", "Blocked On", "VLAN ID", "Session Uptime"}
    ):
        raise ValueError(f"Unexpected session field: {line}")
    if not has_value(value) or (label == "Device-name" and value == "Unknown Device"):
        return
    if label in _FIELDS:
        add(entry, _FIELDS[label], value, line)
    elif label in _TIMERS:
        _timer(line, label, value, entry)
    elif label == "IPv6 Address":
        addresses = entry.setdefault("ipv6_addresses", [])
        addresses.append(value)
        while address := lines.take(r"[\da-fA-F]*:[\da-fA-F:]+"):
            addresses.append(address[0])
    elif label == "Blocked On":
        add(entry, "blocked_on", value.splitlines(), line)
    else:
        _number_field(line, label, value, entry)


def _number_field(line: str, label: str, value: str, entry: dict) -> None:
    if label == "VLAN ID" and value.isdecimal():
        add(entry, "vlan_id", int(value), line)
    elif uptime := re.fullmatch(rf"Session Uptime:\s+{NUMBER}s", line):
        if uptime[1]:
            add(entry, "session_uptime_seconds", int(uptime[1]), line)
    else:
        raise ValueError(f"Unexpected session field: {line}")


def _policy_value(label: str, value: str, line: str) -> tuple[str, str | int | None]:
    if label in _POLICY_FIELDS:
        return _POLICY_FIELDS[label], value if has_value(value) else None
    if label == "Vlan Group" and (vlan := re.fullmatch(rf"Vlan:\s+{NUMBER}", value)):
        return "vlan", int(vlan[1]) if vlan[1] else None
    if label == "Session-Timeout" and (
        timeout := re.fullmatch(rf"{NUMBER}\s+sec", value)
    ):
        return "session_timeout", int(timeout[1]) if timeout[1] else None
    if label == "SGT Value" and value.isdecimal():
        return "sgt", int(value)
    raise ValueError(f"Invalid policy field: {line}")


def _read_policy(lines: Lines, prefix: str, entry: dict) -> None:
    row = lines.expect(r"([^:]+):\s+(.+)")
    line, label, value = row[0], row[1], row[2]
    if not has_value(value) and label in {
        "Vlan Group",
        "Session-Timeout",
        "SGT Value",
        *_ACLS,
    }:
        return
    if prefix == "local_policy" and label in _ACLS:
        acls = entry.setdefault(_ACLS[label], [])
        if value in acls:
            raise ValueError(f"Duplicate ACL: {line}")
        acls.append(value)
        return
    if prefix != "resultant_policy" and (
        template := re.fullmatch(
            rf"(?:Service )?Template:\s+(\S+) \(priority {NUMBER}\)", line
        )
    ):
        field = "service_template" if prefix == "server_policy" else "template"
        if template[2]:
            add(entry, f"{prefix}_priority", int(template[2]), line)
        if has_value(template[1]):
            add(entry, f"{prefix}_{field}", template[1], line)
        return
    field, parsed = _policy_value(label, value, line)
    key = f"{prefix}_{field}"
    if key not in FilteredSessionEntry.__annotations__:
        raise ValueError(f"Unexpected policy field: {line}")
    # IOS prints the same SGT twice in some server and resultant policies.
    if parsed is None or (field == "sgt" and entry.get(key) == parsed):
        return
    add(entry, key, parsed, line)


def _read_methods(lines: Lines, entry: dict) -> None:
    methods: dict[str, MethodEntry] = {}
    if not lines.take(r"(?i)Method status list:\s*empty"):
        lines.expect(_METHOD_HEADER)
        lines.expect(r"Method\s+State")
        while (
            lines.rows
            and lines.next_line not in _POLICIES
            and not lines.next_line.startswith(_METHOD_HEADER)
        ):
            row = lines.expect(r"([^:\s]+)\s+(.+)")
            add(methods, row[1], MethodEntry(method=row[1], state=row[2]), row[0])
    # A MAC and method query can print the entire table twice.
    if "methods" in entry and entry["methods"] != methods:
        raise ValueError(f"Conflicting method status list: {methods}")
    entry["methods"] = methods


def _parse_block(lines: Lines) -> FilteredSessionEntry:
    interface = lines.expect(r"Interface:\s+(\S+)")[1]
    entry: dict = {"interface": canonical_interface_name(interface, os=OS.CISCO_IOSXE)}
    policy = None
    while lines.rows:
        if lines.next_line in _POLICIES:
            policy = _POLICIES[lines.rows.popleft()]
        elif lines.next_line.startswith(_METHOD_HEADER):
            _read_methods(lines, entry)
        elif policy:
            _read_policy(lines, policy, entry)
        else:
            _read_field(lines, entry)
    if "common_session_id" not in entry:
        raise ValueError(f"Missing common session ID for Interface: {interface}")
    return cast(FilteredSessionEntry, entry)


@register(
    OS.CISCO_IOSXE,
    r"show access-session mac (?P<mac>[^\s|]+) details",
    doc_template="show access-session mac <mac> details",
)
@register(
    OS.CISCO_IOSXE,
    r"show access-session mac (?P<mac>[^\s|]+) details switch (?P<switch>[^\s|]+) "
    r"(?P<rp_slot>R\d+)",
    doc_template="show access-session mac <mac> details switch <switch> <rp-slot>",
)
@register(
    OS.CISCO_IOSXE,
    r"show access-session mac (?P<mac>[^\s|]+) details (?P<rp_slot>R\d+)",
    doc_template="show access-session mac <mac> details <rp-slot>",
)
@register(
    OS.CISCO_IOSXE,
    r"show access-session mac (?P<mac>[^\s|]+) interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) details",
    doc_template="show access-session mac <mac> interface <interface> details",
)
@register(
    OS.CISCO_IOSXE,
    r"show access-session mac (?P<mac>[^\s|]+) method (?P<method>[^\s|]+) details",
    doc_template="show access-session mac <mac> method <method> details",
)
@register(
    OS.CISCO_IOSXE,
    r"show access-session mac (?P<mac>[^\s|]+) method (?P<method>[^\s|]+) details "
    r"switch (?P<switch>[^\s|]+) (?P<rp_slot>R\d+)",
    doc_template="show access-session mac <mac> "
    "method <method> details switch <switch> <rp-slot>",
)
@register(
    OS.CISCO_IOSXE,
    r"show access-session mac (?P<mac>[^\s|]+) policy",
    doc_template="show access-session mac <mac> policy",
)
@register(
    OS.CISCO_IOSXE,
    r"show access-session session-id (?P<session_id>[^\s|]+) details",
    doc_template="show access-session session-id <session-id> details",
)
@register(
    OS.CISCO_IOSXE,
    r"show access-session session-id (?P<session_id>[^\s|]+) policy",
    doc_template="show access-session session-id <session-id> policy",
)
@register(
    OS.CISCO_IOSXE,
    rf"show access-session database interface (?P<interface>{INTERFACE_ARGUMENT}) "
    r"details",
    doc_template="show access-session database interface <interface> details",
)
@register(
    OS.CISCO_IOSXE,
    rf"show access-session database interface (?P<interface>{INTERFACE_ARGUMENT}) "
    r"policy",
    doc_template="show access-session database interface <interface> policy",
)
@register(
    OS.CISCO_IOSXE,
    rf"show access-session database interface (?P<interface>{INTERFACE_ARGUMENT}) "
    r"policy switch (?P<switch>[^\s|]+) R0",
    doc_template="show access-session database "
    "interface <interface> policy switch <switch> R0",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions mac (?P<mac>[^\s|]+) details",
    doc_template="show authentication sessions mac <mac> details",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions mac (?P<mac>[^\s|]+) details switch "
    r"(?P<switch>[^\s|]+) R0",
    doc_template="show authentication sessions mac <mac> details switch <switch> R0",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions mac (?P<mac>[^\s|]+) interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) details",
    doc_template="show authentication sessions mac <mac> interface <interface> details",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions mac (?P<mac>[^\s|]+) method "
    r"(?P<method>[^\s|]+) details",
    doc_template="show authentication sessions mac <mac> method <method> details",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions mac (?P<mac>[^\s|]+) method "
    r"(?P<method>[^\s|]+) details switch (?P<switch>[^\s|]+) R0",
    doc_template="show authentication sessions "
    "mac <mac> method <method> details switch <switch> R0",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions mac (?P<mac>[^\s|]+) policy",
    doc_template="show authentication sessions mac <mac> policy",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions session-id (?P<session_id>[^\s|]+) details",
    doc_template="show authentication sessions session-id <session-id> details",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions session-id (?P<session_id>[^\s|]+) policy",
    doc_template="show authentication sessions session-id <session-id> policy",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions database interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) details",
    doc_template="show authentication sessions database interface <interface> details",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions database interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) policy",
    doc_template="show authentication sessions database interface <interface> policy",
)
@register(
    OS.CISCO_IOSXE,
    r"show authentication sessions database interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) policy switch (?P<switch>[^\s|]+) R0",
    doc_template="show authentication sessions "
    "database interface <interface> policy switch <switch> R0",
)
class ShowFilteredSessionDetailsParser(
    BaseParser[
        ShowFilteredSessionDetailsResult,
        "ShowFilteredSessionDetailsResultWithNulls",
    ],
):
    """Parse authentication and access session details and policies."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowFilteredSessionDetailsResult:
        """Read each session under its interface and common session ID."""
        sessions: ShowFilteredSessionDetailsResult = {}
        body = command_body(
            output, r"show (?:access-session|authentication sessions) .+"
        )
        for block in re.split(r"(?m)^[ \t]*-{3,}[ \t]*$", body):
            lines = _session_lines(block)
            if not lines.rows:
                continue
            selected = lines.take(r"Session id=(\S+)")
            entry = _parse_block(lines)
            clients = sessions.setdefault(entry["interface"], {})
            session_id = entry["common_session_id"]
            if selected and selected[1] != session_id:
                raise ValueError(
                    f"{selected[0]} differs from Common Session ID: {session_id}"
                )
            add(clients, session_id, entry, f"Common Session ID: {session_id}")
        if not sessions:
            raise ValueError("No authentication session entries found in output")
        return sessions
