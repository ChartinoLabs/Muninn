"""Parser for 'show access-lists' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios._acl_common import (
    AclParsedFields,
    configured_rule,
    parse_extended_ace_body,
    parse_standard_ace_body,
)
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_access_lists import ShowAccessListsResultWithNulls

AccessListName = Annotated[str, SchemaDoc("Access list name or number.")]


class AccessListEntry(TypedDict):
    """Schema for a single access control entry (ACE)."""

    sequence: int
    action: str
    line: str
    parsed: AclParsedFields
    matches: NotRequired[int]


class AccessList(TypedDict):
    """Schema for a single access list."""

    type: str
    entries: dict[SequenceNumber, AccessListEntry]
    downloaded: NotRequired[bool]
    per_user: NotRequired[bool]


class MacAccessList(TypedDict):
    """MAC rules have no sequence numbers and retain their evaluation order."""

    type: str
    entries: list[str]


class ShowAccessListsResult(TypedDict):
    """Schema for 'show access-lists' parsed output."""

    access_lists: dict[AccessListName, AccessList]
    mac_access_lists: NotRequired[dict[AccessListName, MacAccessList]]


_HEADER = re.compile(
    r"(?P<type>(?:(?:Extended|Standard|Role-based)\s+IP|IPv6(?:\s+FQDN)?|Extended MAC)"
    r"\s+access\s+list)\s+(?P<name>\S+)(?:\s+\((?P<flag>per-user|downloaded)\))?"
)
_MAC_RULE = re.compile(
    r"(?:permit|deny)\s+(?:any|host \S+)\s+(?:any|host \S+)(?:\s+.+)?"
)


def _role_based(body: str) -> AclParsedFields:
    protocol, _, modifier = " ".join(body.split()).partition(" ")
    fields = AclParsedFields(protocol=protocol)
    if modifier:
        if protocol == "icmp":
            fields["icmp_message"] = modifier.strip()
        else:
            fields["extra"] = modifier.split()
    return fields


# Extended IP ACE: <seq> <action> <rest>
_IPV4_ACE_RE = re.compile(
    r"^(?P<sequence>\d+)\s+(?P<action>permit|deny)\s+(?P<rest>.+)$"
)

# IPv6 ACE: <action> <rest> sequence <seq>
_IPV6_ACE_RE = re.compile(
    r"^(?P<action>permit|deny)\s+(?P<rest>.+)\s+sequence\s+(?P<sequence>\d+)$"
)

# Match count: (NNN matches) or (NNN match)
_MATCH_COUNT_RE = re.compile(r"\((\d+)\s+match(?:es)?\)")


_MISSING_MATCH_COUNT = re.compile(rf"\s+\({PLACEHOLDER}\s+match(?:es)?\)")


def _expanded_body(body: str, version: Literal[4, 6]) -> AclParsedFields:
    """Read extra address and port forms in the mixed and FQDN reports."""
    body = " ".join(body.split())
    if version == 6:
        if dynamic := re.fullmatch(r"(\S+) any host dynamic (\S+)", body):
            return {
                "protocol": dynamic[1],
                "source": {"kind": "any"},
                "destination": {"kind": "host dynamic", "value": dynamic[2]},
            }
        if masks := re.fullmatch(
            r"(\S+) " + r"(\S*:\S*) " * 3 + r"(\S*:\S*)(.*)", body
        ):
            parsed = parse_extended_ace_body(
                f"{masks[1]} {masks[2]} {masks[4]}{masks[6]}", ip_version=6
            )
            parsed["source"] = {
                "kind": "network",
                "value": masks[2],
                "wildcard": masks[3],
            }
            parsed["destination"] = {
                "kind": "network",
                "value": masks[4],
                "wildcard": masks[5],
            }
            return parsed

    # A source eq list ends at the next address keyword.
    if ports := re.search(r"\beq ((?:\S+ )+?)(?=any\b|host\b)", body):
        parsed = parse_extended_ace_body(
            body[: ports.start()] + body[ports.end() :], ip_version=version
        )
        parsed["source_port"] = {"operator": "eq", "ports": ports[1].split()}
        return parsed
    parsed = parse_extended_ace_body(body, ip_version=version)
    if (
        version == 6
        and parsed.get("protocol") == "icmp"
        and (extra := parsed.get("extra"))
        and extra[0] in {"nd-ns", "nd-na", "router-solicitation", "redirect"}
    ):
        parsed["icmp_message"] = extra.pop(0)
        if not extra:
            del parsed["extra"]
    return parsed


def _parse_ipv4_ace(
    line: str, acl_type: str, *, expanded: bool
) -> AccessListEntry | None:
    """Parse a single IPv4 ACE line."""
    match = _IPV4_ACE_RE.match(line)
    if not match:
        return None

    sequence = int(match.group("sequence"))
    action = match.group("action")
    rest = match.group("rest").strip()

    full_line = f"{action} {rest}"

    # Extract match count if present
    matches: int | None = None
    mc_match = _MATCH_COUNT_RE.search(full_line)
    if mc_match:
        matches = int(mc_match.group(1))
        full_line = (
            full_line[: mc_match.start()] + full_line[mc_match.end() :]
        ).strip()
        full_line = " ".join(full_line.split())

    body = full_line.split(None, 1)[1] if " " in full_line else ""
    if acl_type.startswith("Standard"):
        parsed = parse_standard_ace_body(body)
    elif acl_type.startswith("Role-based"):
        parsed = _role_based(body)
    elif expanded:
        parsed = _expanded_body(body, 4)
    else:
        parsed = parse_extended_ace_body(body, ip_version=4)

    entry: AccessListEntry = {
        "sequence": sequence,
        "action": action,
        "line": configured_rule(full_line),
        "parsed": parsed,
    }
    if matches is not None:
        entry["matches"] = matches
    return entry


def _parse_ipv6_ace(line: str, *, expanded: bool) -> AccessListEntry | None:
    """Parse a single IPv6 ACE line."""
    match = _IPV6_ACE_RE.match(line)
    if not match:
        return None

    sequence = int(match.group("sequence"))
    action = match.group("action")
    rest = match.group("rest").strip()

    # Remove match count from rest if present
    matches: int | None = None
    mc_match = _MATCH_COUNT_RE.search(rest)
    if mc_match:
        matches = int(mc_match.group(1))
        rest = (rest[: mc_match.start()] + rest[mc_match.end() :]).strip()
        rest = " ".join(rest.split())

    full_line = f"{action} {rest}"
    # rest already includes the protocol as first token (e.g. "ipv6 any any")
    parsed = (
        _expanded_body(rest, 6)
        if expanded
        else parse_extended_ace_body(rest, ip_version=6)
    )

    entry: AccessListEntry = {
        "sequence": sequence,
        "action": action,
        "line": full_line,
        "parsed": parsed,
    }
    if matches is not None:
        entry["matches"] = matches
    return entry


def _read_acl(
    result: ShowAccessListsResult,
    header: re.Match[str],
    rows: list[str],
    *,
    strict: bool,
) -> None:
    name, acl_type = header["name"], header["type"]
    if acl_type.startswith("Extended MAC"):
        for row in rows:
            if not _MAC_RULE.fullmatch(row):
                raise ValueError(f"Invalid MAC rule: {row}")
        add(
            result.setdefault("mac_access_lists", {}),
            name,
            MacAccessList(type=acl_type, entries=rows),
            header[0],
        )
        return

    acl = AccessList(type=acl_type, entries={})
    add(result["access_lists"], name, acl, header[0])
    if header["flag"] == "per-user":
        acl["per_user"] = True
    elif header["flag"] == "downloaded":
        acl["downloaded"] = True
    for row in rows:
        rule = _MISSING_MATCH_COUNT.sub("", row) if strict else row
        entry = (
            _parse_ipv6_ace(rule, expanded=strict)
            if acl_type.startswith("IPv6")
            else _parse_ipv4_ace(rule, acl_type, expanded=strict)
        )
        if entry:
            add(acl["entries"], str(entry["sequence"]), entry, row)
        elif strict:
            raise ValueError(f"Invalid ACL entry: {row}")


@register(OS.CISCO_IOSXE, r"show ip access-list (?P<acl>[^\s|]+)")
@register(OS.CISCO_IOSXE, r"show access-lists (?P<acl>\S+)")
@register(OS.CISCO_IOSXE, r"show ip access-lists (?P<acl>\S+)")
@register(OS.CISCO_IOSXE, "show ip access-lists")
@register(OS.CISCO_IOSXE, "show access-lists")
@register(OS.CISCO_IOSXE, "show access-list")
class ShowAccessListsParser(
    BaseParser[ShowAccessListsResult, "ShowAccessListsResultWithNulls"]
):
    """Parser for 'show access-lists' on IOS-XE.

    Read numbered IP rules and ordered MAC rules in the same report.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowAccessListsResult:
        """Parse 'show access-lists' output.

        Args:
            output: Raw CLI output from 'show access-lists' command.

        Returns:
            Parsed data with access lists keyed by name.

        Raises:
            ValueError: If no access lists found in output.
        """
        body = command_body(output, r"show (?:ip )?access-lists?(?: \S+)?")
        lines = [line.strip() for line in body.splitlines() if line.strip()]
        headers = [
            (i, m) for i, line in enumerate(lines) if (m := _HEADER.fullmatch(line))
        ]
        if not headers:
            raise ValueError("No access lists found in output")
        # Legacy IP-only reports allow unrelated diagnostic lines.
        strict = any(
            m["flag"]
            or m["type"].startswith(("IPv6 FQDN", "Role-based", "Extended MAC"))
            for _, m in headers
        )
        if strict and headers[0][0]:
            raise ValueError(f"Unexpected row before ACL: {lines[0]}")
        result = ShowAccessListsResult(access_lists={})
        ends = [i for i, _ in headers[1:]] + [len(lines)]
        for (start, header), end in zip(headers, ends, strict=True):
            _read_acl(result, header, lines[start + 1 : end], strict=strict)
        return result
