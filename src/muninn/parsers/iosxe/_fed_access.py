"""Shared table and per-ASIC ACL readers for IOS-XE FED access security."""

import re
from collections.abc import Iterator
from typing import Annotated, TypedDict, cast

from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._fields import CELL, add, counter_value, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.schema import SchemaDoc

AsicId = Annotated[str, SchemaDoc("ASIC number.")]
VrfId = Annotated[str, SchemaDoc("VRF ID.")]
AclOid = Annotated[str, SchemaDoc("ACL object ID.")]
Position = Annotated[str, SchemaDoc("Position in the ACL.")]
HEX = r"0x[\da-fA-F]+"


def fed_lines(output: str) -> Lines:
    """Recognize full and abbreviated FED command echoes, including a leading $."""
    return Lines(
        output, r"\$?sh(?:ow)? plat(?:form)? (?:soft(?:ware)?|hardware) fed .+"
    )


def heading(lines: Lines, title: str, divider: str = r"[-\s]+") -> list[int]:
    """Validate the heading and return column starts for sparse rows."""
    header = lines.expect(r"\s+".join(map(re.escape, title.split())))[0]
    rule = lines.expect(divider)[0]
    if len(rule.split()) > 1:
        return [m.start() for m in re.finditer("-+", rule)]
    if header.startswith("|"):
        return [m.start() for m in re.finditer(r"\|", header)][:-1]
    return [0, *(m.end() for m in re.finditer(r"\s{2,}", header))]


def _column_match(
    lines: Lines, pattern: str, starts: list[int], *, indexed: bool
) -> re.Match[str] | None:
    line = lines.next_line
    if not line:
        return None
    if match := re.fullmatch(pattern, line):
        return match
    if len(lines.rows) > 1 and re.fullmatch(rf"(?:\d+\s+)?{INTERFACE_NAME}", line):
        wrapped = re.fullmatch(pattern, f"{line} {lines.rows[1]}")
        if wrapped and (indexed or wrapped[1] == line):
            lines.rows.popleft()
            return wrapped
    # Lines strips indentation, including padding before the client row index.
    if indexed and len(starts) > 1:
        index = line.split()[0]
        line = index.rjust(starts[1] - 1) + line[len(index) :]
    if " " not in line:
        return None
    aligned = cells(line, starts)
    return re.fullmatch(pattern, "  ".join(value or "-" for value in aligned))


def column_rows(
    lines: Lines, pattern: str, starts: list[int], *, indexed: bool = False
) -> Iterator[re.Match[str]]:
    """Read complete, wrapped, or aligned sparse rows until the next section."""
    row = _column_match(lines, pattern, starts, indexed=indexed)
    if not row:
        raise ValueError(
            f"Expected table row, got: {lines.next_line or 'end of output'}"
        )
    while row:
        lines.rows.popleft()
        yield row
        row = _column_match(lines, pattern, starts, indexed=indexed)


def table_rows(lines: Lines, pattern: str) -> Iterator[re.Match[str]]:
    """Require at least one row and leave the next table or footer for its reader."""
    yield lines.expect(pattern)
    while row := lines.take(pattern):
        yield row


def yes_no(value: str, row: str) -> bool:
    """Read a reported Yes/No flag in a table or storm control block."""
    if value not in {"Yes", "No"}:
        raise ValueError(f"Expected Yes or No: {row}")
    return value == "Yes"


def _true_false(value: str, row: str) -> bool:
    if value not in {"TRUE", "FALSE"}:
        raise ValueError(f"Expected TRUE or FALSE: {row}")
    return value == "TRUE"


def read_flag(lines: Lines, label: str) -> bool | None:
    """Consume an optional TRUE/FALSE field in a snooping VLAN report."""
    row = lines.next_line
    value = lines.value(rf"{re.escape(label)}:\s*(.*)")
    return _true_false(value, row) if value is not None else None


def values(
    row: re.Match[str], *integers: str, yes_no_fields: tuple[str, ...] = ()
) -> dict[str, str | int | bool]:
    """Read named columns, excluding placeholders and underscore-prefixed keys."""
    fields: dict[str, str | int | bool] = {}
    for key, value in row.groupdict().items():
        if key.startswith("_") or value is None or is_placeholder(value):
            continue
        if key in yes_no_fields:
            fields[key] = yes_no(value, row[0])
        elif key in integers:
            if not value.isdecimal():
                raise ValueError(f"Invalid number: {row[0]}")
            fields[key] = int(value)
        else:
            fields[key] = value
    return fields


class AclEntry(TypedDict, total=False):
    """Fields printed for an ACL position."""

    protocol: str
    src_port: int
    dst_port: int
    message_type: str
    code: int
    action: str
    counter_oid: str


Acls = dict[AsicId, dict[AclOid, dict[Position, AclEntry]]]
_ACL = r"Information about ACL with OID\((\d+)\) on ASIC\((\d+)\)"
_COLUMNS = {
    "Position Action Counter OID": "",
    "Position Protocol Src Port Dst Port Action Counter OID": (
        rf"(?P<protocol>{CELL})\s+(?P<src_port>{NUMBER})\s+(?P<dst_port>{NUMBER})\s+"
    ),
    "Position Protocol Message Type Code Action Counter OID": (
        rf"(?P<protocol>{CELL})\s+(?P<message_type>.+?)\s+(?P<code>{NUMBER})\s+"
    ),
}


def _positions(lines: Lines) -> dict[str, AclEntry]:
    entries: dict[str, AclEntry] = {}
    while lines.next_line.startswith("Position"):
        title = " ".join(lines.next_line.split())
        if title not in _COLUMNS:
            raise ValueError(f"Unexpected ACL columns: {lines.next_line}")
        header = lines.next_line
        heading(lines, title)
        starts = [
            m.start()
            for m in re.finditer(
                r"Position|Protocol|Src|Dst|Message|Code|Action|Counter", header
            )
        ]
        pattern = (
            # A blank protocol must not consume the first word of a message.
            rf"(\d+)\s{{1,{starts[1]}}}{_COLUMNS[title]}"
            rf"(?P<action>{CELL})\s+(?P<counter_oid>{NUMBER})"
        )
        for row in column_rows(lines, pattern, starts):
            entry = cast(AclEntry, values(row, "src_port", "dst_port", "code"))
            add(entries, row[1], entry, row[0])
    if not entries:
        raise ValueError(f"Missing ACL entries before: {lines.next_line}")
    return entries


def read_acls(lines: Lines) -> Acls:
    """Group all position tables under the printed ASIC and ACL OID."""
    section = lines.take(r"=+ ASIC Specific Section =+")
    acls: Acls = {}
    while acl := lines.take(_ACL):
        add(acls.setdefault(acl[2], {}), acl[1], _positions(lines), acl[0])
    if section and not acls:
        raise ValueError(f"Missing ASIC data before: {lines.next_line}")
    return acls


def access_fields(
    rows: list[str],
    labels: dict[str, str],
    integers: set[str],
    *,
    flags: tuple[str, ...] = (),
) -> dict[str, object]:
    """Accept both FED label separators and preserve the original row in errors."""
    fields: dict[str, object] = {}
    seen: set[str] = set()
    for row in rows:
        match = re.fullmatch(r"([^:=]+)[:=]\s*(.*)", row)
        if not match:
            raise ValueError(f"Invalid field: {row}")
        key = labels.get(" ".join(match[1].split()))
        if not key or key in seen:
            raise ValueError(f"Unexpected or duplicate field: {row}")
        seen.add(key)
        value = match[2]
        if key in {"oids_programmed", "interface_local"} and not is_placeholder(value):
            value = _asic_field(fields, key, value, row)
        if is_placeholder(value):
            continue
        if key in flags:
            fields[key] = _true_false(value, row)
        elif key in integers:
            fields[key] = counter_value(value, row)
        else:
            fields[key] = value
    return fields


class SisfData(TypedDict, total=False):
    """Shared SISF state and programming diagnostics."""

    if_id: str
    sisf_enable: bool
    internal_error: str
    low_level_error: str
    oids_programmed: int
    oids_programmed_asic: str
    no_acl_diagnostic: int
    invalid_acl_diagnostic: int
    redundant_active_diagnostic: int
    redundant_deactivate_diagnostic: int
    acls: Acls


_SISF_LABELS = {
    "Interface ID (if-id)": "if_id",
    "SISF enable": "sisf_enable",
    "Number of OIDs programmed": "oids_programmed",
    "Internal error": "internal_error",
    "Low-level error": "low_level_error",
    "No ACL diagnostic": "no_acl_diagnostic",
    "Invalid ACL diagnostic": "invalid_acl_diagnostic",
    "Redundant active diagnostic": "redundant_active_diagnostic",
    "Redundant deactivate diagnostic": "redundant_deactivate_diagnostic",
}


def sisf_fields(lines: Lines, labels: dict[str, str]) -> dict[str, object]:
    """Read SISF fields up to the ACL section or the next port or VLAN."""
    rows = []
    qualifier = None
    while lines.rows and not lines.next_line.startswith(
        ("FED SISF ", "==", "Information about ACL")
    ):
        row = lines.rows.popleft()
        if member := re.fullmatch(
            r"(EtherChannel\s+member:.*?)\s+\((Not programmed)\)", row
        ):
            row, qualifier = member.groups()
        rows.append(row)
    numbers = {key for key in _SISF_LABELS.values() if key.endswith("_diagnostic")}
    data = access_fields(
        rows,
        _SISF_LABELS | labels,
        numbers | {"reference_count", "oids_programmed"},
        flags=(
            "sisf_enable",
            "target_port",
            "target_vlan",
            "interface_local",
            "etherchannel_member",
            "interface_active",
            "etherchannel",
        ),
    )
    if qualifier is not None:
        data["etherchannel_member_qualifier"] = qualifier
    if acls := read_acls(lines):
        data["acls"] = acls
    return data


def _asic_field(data: dict[str, object], key: str, value: str, row: str) -> str:
    match = re.fullmatch(rf"(?:({CELL})\s+)?on ASIC ({HEX})", value)
    if not match:
        raise ValueError(f"Invalid ASIC field: {row}")
    data[key + "_asic"] = match[2]
    return match[1] or ""
