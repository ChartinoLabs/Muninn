"""Address-resolution registrations shared by IOS-XE LISP server commands."""

import re
from collections.abc import Iterator
from typing import Annotated, NotRequired, TypedDict, cast

from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    is_placeholder,
    named_blocks,
    read_fields,
)
from muninn.patterns import MAC_ADDRESS
from muninn.schema import SchemaDoc

from ._lisp_reports import Endpoint, check_scope, match_row, sections
from ._lisp_tables import ETR_ENDPOINT as PEER
from ._security import IP_ADDRESS as IP

HardwareAddress = Annotated[str, SchemaDoc("Hardware address with prefix length.")]


class RegistrationErrors(TypedDict):
    """Registration error counters."""

    authentication_failures: NotRequired[int]
    allowed_locators_mismatch: NotRequired[int]


class EtrRegistration(TypedDict):
    """Registration reported by an ETR."""

    local: NotRequired[bool]
    last_registered: NotRequired[str]
    ttl: NotRequired[str]
    xtr_id: NotRequired[str]
    site_id: NotRequired[str]
    registered_addresses: NotRequired[list[str]]
    l3_instance_id: NotRequired[str]


class Registration(TypedDict):
    """Registration times, errors, and ETRs for one address binding."""

    first_registered: NotRequired[str]
    last_registered: NotRequired[str]
    registration_errors: NotRequired[RegistrationErrors]
    etrs: NotRequired[dict[Endpoint, EtrRegistration]]


class HostRegistration(Registration):
    """Forward address binding."""

    hardware_address: NotRequired[str]


class HardwareRegistration(Registration):
    """Reverse address binding."""

    host_addresses: NotRequired[list[str]]


_HEADER = r" data for router lisp (?P<router>\d+) instance-id (?P<iid>\d+)"
_ETR = rf"ETR (\(local\))?({PEER}|{IP})"
_ADDRESSES = {
    "Host Address": IP,
    "Hardware Address": MAC_ADDRESS,
    "Registered addr": rf"{MAC_ADDRESS}|{IP}",
}
_TIMES = {"First registered": "first_registered", "Last registered": "last_registered"}
_ETR_FIELDS = {
    "Last registered": "last_registered",
    "TTL": "ttl",
    "xTR-ID": "xtr_id",
    "Site-ID": "site_id",
    "L3 Instance ID": "l3_instance_id",
    "Registered addr": "registered_addresses",
}


def resolution_tables(
    output: str, *, reverse: bool
) -> Iterator[tuple[str, str, list[str], str | None]]:
    """Keep per-instance replies alongside populated resolution tables."""
    title = "Reverse-Address-resolution" if reverse else "Address-resolution"
    for router, iid, rows in sections(output, title + _HEADER, aligned=False):
        if not rows:
            raise ValueError(f"Missing {title} data for router {router} IID {iid}")
        if (
            reverse
            and router
            and iid
            and (
                rows[0] == "% EID table not enabled for MAC."
                or re.fullmatch(
                    rf"% Could not find instance-id {iid} EID {MAC_ADDRESS}"
                    r" in site database\.",
                    rows[0],
                )
            )
        ):
            if len(rows) > 1:
                raise ValueError(f"Unexpected row after LISP reply: {rows[1]}")
            yield router, iid, [], rows[0]
        else:
            m = match_row(title + _HEADER, rows[0])
            check_scope(router, iid, m["router"], m["iid"], rows[0])
            if len(rows) == 1:
                raise ValueError(f"Missing bindings after {rows[0]}")
            yield m["router"], m["iid"], rows[1:], None


def registration_fields(
    rows: list[str], labels: dict[str, str], integers: set[str]
) -> dict[str, object]:
    """Separate the registration error subsection from the binding fields."""
    boundary = (
        rows.index("Registration errors:")
        if "Registration errors:" in rows
        else len(rows)
    )
    fields: dict[str, object] = dict(
        read_fields(rows[:boundary], labels, integers, strict=True)
    )
    if boundary < len(rows):
        errors = {
            "Authentication failures": "authentication_failures",
            "Allowed locators mismatch": "allowed_locators_mismatch",
        }
        fields["registration_errors"] = read_fields(
            rows[boundary + 1 :], errors, set(errors.values()), strict=True
        )
    return fields


def _address_lines(rows: list[str]) -> list[str]:
    """Attach wrapped IP addresses only to an address field."""
    result: list[str] = []
    for row in rows:
        label, sep, value = row.partition(":")
        if sep and label in _ADDRESSES:
            value = value.strip()
            if is_placeholder(value):
                row = label + ":"
            elif not re.fullmatch(_ADDRESSES[label], value):
                raise ValueError(f"Invalid registration address: {row}")
        if (
            result
            and result[-1].startswith(("Host Address:", "Registered addr:"))
            and re.fullmatch(IP, row)
        ):
            if row in result[-1].split():
                raise ValueError(f"Duplicate registration address: {row}")
            result[-1] += " " + row
        else:
            result.append(row)
    return result


def _etr(match: re.Match[str], rows: list[str]) -> EtrRegistration:
    fields = read_fields(_address_lines(rows), _ETR_FIELDS, set(), strict=True)
    entry = cast(EtrRegistration, fields)
    if match[1]:
        entry["local"] = True
    if entry.get("site_id", "").lower() == "unspecified":
        del entry["site_id"]
    if addresses := fields.get("registered_addresses"):
        entry["registered_addresses"] = str(addresses).split()
    return entry


def _binding(rows: list[str], *, reverse: bool) -> dict[str, object]:
    boundary = next(
        (i for i, row in enumerate(rows) if row.startswith("ETR ")), len(rows)
    )
    address = (
        {"Host Address": "host_addresses"}
        if reverse
        else {"Hardware Address": "hardware_address"}
    )
    fields = registration_fields(
        _address_lines(rows[:boundary]), _TIMES | address, set()
    )
    if hosts := fields.get("host_addresses"):
        fields["host_addresses"] = str(hosts).split()
    etrs: dict[str, EtrRegistration] = {}
    for m, body in blocks(rows[boundary:], _ETR):
        add(etrs, m[2], _etr(m, body), m[0])
    if etrs:
        fields["etrs"] = etrs
    if not fields:
        raise ValueError(f"Missing address registration: {rows}")
    return fields


def bindings(
    rows: list[str], *, reverse: bool
) -> Iterator[tuple[str, str, dict[str, object]]]:
    """Read each site's registrations by hardware address or host prefix."""
    key = (
        rf"Hardware Address:\s+({MAC_ADDRESS}/\d+)"
        if reverse
        else rf"Host Address:\s+({IP}/\d+)"
    )
    for site, body in named_blocks(rows, re.compile(r"Site name:\s+(.+)")).items():
        for address, record in named_blocks(body, re.compile(key)).items():
            yield site, address, _binding(record, reverse=reverse)
