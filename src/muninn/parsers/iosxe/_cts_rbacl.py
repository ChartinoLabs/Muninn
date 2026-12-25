"""Read role-based ACLs shared by IOS-XE CTS policy reports."""

from typing import Annotated, NotRequired, TypedDict

from muninn.parsers.iosxe._security import Lines
from muninn.schema import SchemaDoc

AclName = Annotated[str, SchemaDoc("Role-based ACL name.")]


class Rbacl(TypedDict):
    """Role-based access list, policy flags, and ordered ACEs."""

    ip_protocol_version: NotRequired[str]
    refcnt: NotRequired[int]
    flag: NotRequired[str]
    flags: NotRequired[list[str]]
    stale: NotRequired[str]
    sessions_installed: NotRequired[list[str]]
    num_aces: NotRequired[int]
    aces: list[str]


def flags(lines: Lines) -> list[str]:
    """Read the flag names printed beneath a bitmask."""
    names = []
    while row := lines.take(r"POLICY_\S+"):
        names.append(row[0])
    return names


def read_acl(lines: Lines) -> tuple[str, Rbacl]:
    """Read one named RBACL with optional SGT policy details."""
    name = lines.expect(r"name\s*=\s*(\S+)")[1]
    acl = Rbacl(aces=[])
    if version := lines.value(r"IP protocol version\s*=\s*(.+)"):
        acl["ip_protocol_version"] = version
    if (count := lines.number(r"refcnt\s*=\s*(.+)")) is not None:
        acl["refcnt"] = count
    if flag := lines.value(r"flag\s*=\s*(.+)"):
        acl["flag"] = flag
    if names := flags(lines):
        acl["flags"] = names
    if stale := lines.value(r"stale\s*=\s*(.+)"):
        acl["stale"] = stale
    _entries(lines, name, acl)
    return name, acl


def _entries(lines: Lines, name: str, acl: Rbacl) -> None:
    if lines.take("sessions installed:"):
        acl["sessions_installed"] = []
        while row := lines.take(r"session hld\((\S+)\)"):
            acl["sessions_installed"].append(row[1])
    lines.expect("RBACL ACEs:")
    if (total := lines.number(r"Num ACEs:\s*(.+)")) is not None:
        acl["num_aces"] = total
    while ace := lines.take(r"(?:permit|deny)\s+\S+.*"):
        acl["aces"].append(ace[0])
    if not acl["aces"] and acl.get("num_aces") != 0:
        raise ValueError(f"Missing ACE for {name}: {lines.next_line}")
