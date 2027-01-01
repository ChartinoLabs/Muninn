"""Read RouterOS numbered print rows, their flags, and their comments."""

import csv
import re
from collections.abc import Iterable, Iterator
from functools import cache
from typing import TypeVar, cast, get_type_hints

from muninn.nulls import required_fields
from muninn.os import OS
from muninn.parsers._fields import populated
from muninn.patterns import MAC_ADDRESS_COLON_RE
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")
Row = tuple[str, dict[str, str]]
_ECHO = re.compile(r"\d\d:\d\d:\d\d echo: .+")
_PROMPT = r"(?:\[[^\]]+@[^\]]+\]\s*|[\w.-]*)[>#]"
_COMMAND = re.compile(
    rf"{_PROMPT}\s*/?(?:ping(?:\s+.+)?|"
    r"(?:interface|ip|ipv6|log|routing|snmp|system|tool|user)[\s/].+)"
)
_LABEL = r"[a-z][\w-]*"
_ROUTE_FLAGS = re.compile(r"\s*(?P<flags>[A-Z]+[a-z]?)\s+(?=dst-address=)")
_WRAPPED_NAME = re.compile(
    r"(?:^|\s)(?:name|(?:in-|out-|master-)?interface|interface-name|gateway|list|"
    r"host-name|server|ssid|radio-name|security-profile|wds-default-bridge|"
    r'supplicant-identity|mschapv2-username)=[^"=]+$'
)
_QUOTED_LISTS = {
    "interface",
    "gateway",
    "immediate_gw",
    "gateway_status",
    "address_lists",
}
_INTERFACES = {
    "interface",
    "on_interface",
    "default_name",
    "ifname",
    "in_interface",
    "out_interface",
    "vrf_interface",
    "interface_name",
    "update_source",
    "master_interface",
    "wds_default_bridge",
}
_ITEM = r'(?:"(?:\\.|[^"\\])*"|[^",]*?)'


def interface_name(name: str) -> str:
    """Keep RouterOS interface names exactly as printed."""
    return canonical_interface_name(name, os=OS.MIKROTIK_ROUTEROS)


def lines(output: str) -> Iterator[str]:
    """Ignore console messages and strip terminal prompts only at the edges."""
    rows = [
        raw.rstrip()
        for raw in output.splitlines()
        if raw.strip() and not _ECHO.fullmatch(raw.strip())
    ]
    if rows and _COMMAND.fullmatch(rows[0].strip()):
        rows.pop(0)
    if rows and re.fullmatch(_PROMPT, rows[-1].strip()):
        rows.pop()
    return iter(rows)


def pairs(
    line: str, *, lists: tuple[str, ...] = ("slaves",), label: str = _LABEL
) -> dict[str, str]:
    """Split at the next assignment, keeping unquoted spaces and base64 padding."""
    pair = re.compile(rf"({label})=({_ITEM}(?:,{_ITEM})*?)(?=\s+{label}=|$)")
    values: dict[str, str] = {}
    pos = 0
    while pos < len(line):
        match = pair.match(line, pos)
        if not match or match[1] in values:
            raise ValueError(f"Invalid or duplicate assignment: {line}")
        key, value = match.groups()
        if key not in lists and value.startswith('"'):
            value = value[1:-1]
        values[key] = value
        pos = match.end()
        while pos < len(line) and line[pos].isspace():
            pos += 1
    return values


def _comment(first: str, remaining: Iterator[str], field: str) -> tuple[str, str]:
    parts = [first.removeprefix(";;;").strip()]
    for line in remaining:
        if line.lstrip().startswith(field + "="):
            return "\n".join(parts), line.strip()
        if field != "name" or re.match(r"\s*\d+\s", line):
            raise ValueError(f"Missing row after comment: {first}\n{line}")
        parts.append(line.strip())
    raise ValueError(f"Missing row after comment: {first}")


def _continues(row: str, line: str, label: str) -> bool:
    if not line[0].isspace() or re.match(r"\s*\d+\s", line) or _ROUTE_FLAGS.match(line):
        return False
    if not (
        _ROUTE_FLAGS.match(row) or re.match(rf"\s*(?:\d+\s+[A-Za-z* ]*)?{label}=", row)
    ):
        return False
    if re.match(rf"{label}=", line.lstrip()) or row.count('"') % 2:
        return True
    return bool(_WRAPPED_NAME.search(row) and re.search(rf"\s{label}=", line))


def _assignments(output: str, label: str) -> Iterator[str]:
    """Rejoin indented continuations, keeping comments and numbered rows separate."""
    row = ""
    for line in lines(output):
        if _continues(row, line, label):
            row += " " + line.lstrip()
            continue
        if row:
            yield row
        row = line
    if row:
        yield row


def print_rows(
    output: str,
    *,
    first_field: str = "name",
    lists: tuple[str, ...] = ("slaves",),
    slash_labels: bool = False,
) -> Iterator[Row]:
    """Read detail or terse assignments after a row position and optional flags."""
    # Wireless rate labels include "a/g". In other menus a slash can be free text.
    label = r"[a-z][\w/-]*" if slash_labels else _LABEL
    # Protocol and NAT flags can be lowercase, as in "Db" and "S Cs".
    number = re.compile(rf"\s*\d+\s+(?P<flags>(?:[A-Z* ]|[a-z](?= ))*)(?=;;;|{label}=)")
    remaining = _assignments(output, label)
    for index, line in enumerate(remaining):
        if index == 0 and line.startswith("Flags:"):
            continue
        match = number.match(line)
        if not match and first_field == "dst-address":
            # Dynamic routes can start directly with the protocol flags.
            match = _ROUTE_FLAGS.match(line)
        if not match:
            raise ValueError(f"Invalid print row: {line}")
        body = line[match.end() :]
        comment = None
        if body.startswith(";;;"):
            comment, body = _comment(body, remaining, first_field)
            line = f"{line}\n{body}"
        values = pairs(body, lists=lists, label=label)
        if "flags" in values or (comment is not None and "comment" in values):
            raise ValueError(f"Duplicate field: {line}")
        if comment is not None:
            values["comment"] = comment
        if flags := match["flags"].replace(" ", ""):
            values["flags"] = flags
        yield line, values


@cache
def _fields(schema: type) -> tuple[dict[str, object], set[str]]:
    return get_type_hints(schema), required_fields(schema)


def _value(key: str, value: str, kind: object) -> object:
    if key == "flags":
        return list(value)
    if kind == list[str]:
        if key in _QUOTED_LISTS:
            parts = next(csv.reader([value.replace(r"\"", '""')]))
            if key in {"address_lists", "gateway_status"}:
                return parts
            return [interface_name(part) for part in parts]
        if key == "slaves":
            return [interface_name(part) for part in next(csv.reader([value]))]
        return value.split(",")
    if kind is int or (kind == (int | str) and value.isdecimal()):
        return int(value)
    if kind is bool:
        return {"yes": True, "no": False}[value]
    if key in _INTERFACES or key == "primary":
        return interface_name(value)
    return value


def _reported(key: str, value: str) -> bool:
    """Names and free text can literally be 'none' or 'unknown'."""
    if value == '""' and (key == "slaves" or key in _QUOTED_LISTS):
        return False
    if key in _INTERFACES or key in {
        "name",
        "comment",
        "message",
        "slaves",
        "ssid",
        "radio_name",
        "security_profile",
        "supplicant_identity",
        "mschapv2_username",
    }:
        return bool(value)
    if key in {"authentication", "security"} and value == "none":
        return True
    if key == "status" and value == "unknown":
        return True
    if key in {"state", "tcp_state"} and value.lower() == "unknown":
        return True
    return populated(value)


def entry(
    schema: type[_T],
    values: dict[str, str],
    line: str,
    *,
    none_settings: tuple[str, ...] = (),
) -> _T:
    """Validate printed labels and convert scalar and comma-separated fields."""
    types, required = _fields(schema)
    result: dict[str, object] = {}
    for label, value in values.items():
        key = label.replace("-", "_").replace("/", "_")
        if key not in types or key in result:
            raise ValueError(f"Unexpected or duplicate {label}: {line}")
        if _reported(key, value) or (value == "none" and key in none_settings):
            try:
                result[key] = _value(key, value, types[key])
            except (KeyError, ValueError) as exc:
                raise ValueError(f"Invalid {label}: {line}") from exc
    if missing := required - result.keys():
        raise ValueError(f"Missing {sorted(missing)}: {line}")
    return cast(_T, result)


def identifier(values: dict[str, str], key: str, line: str) -> str:
    """Remove a required identifier before parsing the remaining fields."""
    value = values.pop(key, "")
    if not value:
        raise ValueError(f"Missing {key}: {line}")
    return value


def add(entries: dict[str, _T], key: str, item: _T, line: str) -> None:
    """Reject duplicate identifiers without overwriting an earlier row."""
    if key in entries:
        raise ValueError(f"Duplicate {key!r}: {line}")
    entries[key] = item


def named_rows(
    rows: Iterable[Row],
    schema: type[_T],
    *,
    interfaces: bool = False,
    none_settings: tuple[str, ...] = (),
) -> dict[str, _T]:
    """Index rows by the name printed in the menu."""
    result: dict[str, _T] = {}
    for line, values in rows:
        name = identifier(values, "name", line)
        if interfaces:
            name = interface_name(name)
        item = entry(schema, values, line, none_settings=none_settings)
        add(result, name, item, line)
    if not result:
        raise ValueError("No named rows found")
    return result


def mac_rows(output: str, schema: type[_T]) -> dict[str, _T]:
    """Index discovery or binding rows by the printed MAC address."""
    result: dict[str, _T] = {}
    for line, fields in print_rows(output, lists=("interface",)):
        mac = identifier(fields, "mac-address", line)
        if not MAC_ADDRESS_COLON_RE.fullmatch(mac):
            raise ValueError(f"Invalid MAC address: {line}")
        add(result, mac, entry(schema, fields, line), line)
    if not result:
        raise ValueError("No MAC addresses found")
    return result


def labeled_fields(rows: Iterable[str], labels: set[str]) -> dict[str, str]:
    """Validate labels before applying RouterOS field-specific placeholders."""
    values: dict[str, str] = {}
    for line in rows:
        label, separator, value = line.partition(":")
        if not separator or label not in labels:
            raise ValueError(f"Unexpected field: {line}")
        add(values, label, value.strip(), line)
    return {k: v for k, v in values.items() if _reported(k.replace("-", "_"), v)}


def labeled_entry(output: str, schema: type[_T]) -> _T:
    """Read a RouterOS system report, including a leading comment if printed."""
    fields, _ = _fields(schema)
    rows = (line.strip() for line in lines(output))
    labels = {name.replace("_", "-") for name in fields}
    values = labeled_fields(
        ("comment:" + line[3:] if line.startswith(";;;") else line for line in rows),
        labels,
    )
    return entry(schema, values, output)
