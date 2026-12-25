"""External LSA details shared by the Type-5 and Type-7 databases."""

import re
from typing import NotRequired, TypedDict, cast

from muninn.parsers.iosxe._ospfv3 import (
    NUMBER,
    VALUE,
    blocks,
    insert,
    number_or_text,
    read_fields,
    reported,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.schema import AdvertisingRouter, LinkStateId


class ExternalLsaEntry(TypedDict):
    """External link advertisement from one router."""

    ls_age: NotRequired[int]
    ls_type: str
    link_state_id: str
    advertising_router: str
    ls_seq_number: NotRequired[str]
    checksum: NotRequired[str]
    length: NotRequired[int]
    prefix_address: str
    prefix_length: NotRequired[int]
    options: NotRequired[str]
    metric_type: NotRequired[str | int]
    metric_type_description: NotRequired[str]
    metric: NotRequired[str | int]
    external_route_tag: NotRequired[int]
    forward_address: NotRequired[str]


LsaTable = dict[LinkStateId, dict[AdvertisingRouter, ExternalLsaEntry]]

_AGE = re.compile(rf"LS age: ({NUMBER})")
_FIELDS = (
    re.compile(r"LS Type: (?P<ls_type>.+)"),
    re.compile(r"Link State ID: (?P<link_state_id>\S+)"),
    re.compile(rf"Advertising Router: (?P<advertising_router>{IPV4_ADDRESS})"),
    re.compile(rf"LS Seq Number: (?P<ls_seq_number>{VALUE})"),
    re.compile(rf"Checksum: (?P<checksum>{VALUE})"),
    re.compile(rf"Length: (?P<length>{NUMBER})"),
    re.compile(r"Prefix Address: (?P<prefix_address>\S+)"),
    re.compile(
        rf"Prefix Length: (?P<prefix_length>{NUMBER}), Options: (?P<options>.+)"
    ),
    re.compile(
        rf"Metric Type: (?P<metric_type>{VALUE})"
        r"(?: \((?P<metric_type_description>.+)\))?"
    ),
    re.compile(rf"Metric: (?P<metric>{VALUE})"),
    re.compile(rf"External Route Tag: (?P<external_route_tag>{NUMBER})"),
    re.compile(rf"Forward Address: (?P<forward_address>{VALUE})"),
)
_NUMBERS = frozenset({"length", "prefix_length", "external_route_tag"})


def parse_lsas(lines: list[str]) -> LsaTable:
    """Require a complete LSA and key it by link state ID and advertising router."""
    lsas: LsaTable = {}
    for header, body in blocks(lines, _AGE):
        entry: dict = {}
        if reported(header[1]):
            entry["ls_age"] = int(header[1])
        for line in body:
            if not read_fields(line, entry, _FIELDS, numbers=_NUMBERS):
                raise ValueError(f"Invalid external LSA field: {line}")
        if missing := ExternalLsaEntry.__required_keys__ - entry.keys():
            raise ValueError(f"Missing {sorted(missing)} in LSA: {header[0]} {body}")
        for field in ("metric_type", "metric"):
            if field in entry:
                entry[field] = number_or_text(entry[field])
        routers = lsas.setdefault(entry["link_state_id"], {})
        insert(
            routers,
            entry["advertising_router"],
            cast(ExternalLsaEntry, entry),
            f"Link State ID: {entry['link_state_id']}, "
            f"Advertising Router: {entry['advertising_router']}",
        )
    if not lsas:
        raise ValueError("Missing external LSAs")
    return lsas
