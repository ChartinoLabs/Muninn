"""Shared PDM steering service details in policy and service output."""

import re
from ipaddress import ip_address
from typing import Annotated, NotRequired, TypedDict, cast

from muninn.schema import SchemaDoc

from ._fields import CELL, add, counter_value, named_blocks, read_fields

ServiceName = Annotated[str, SchemaDoc("Steering service name.")]
RlocAddress = Annotated[str, SchemaDoc("Routing locator IP address.")]


class Rloc(TypedDict):
    """Routing locator with its printed selection marker."""

    marker: NotRequired[str]
    index: int
    weight: NotRequired[int]
    priority: NotRequired[int]


class ServiceDetail(TypedDict, total=False):
    """Service attributes and routing locators."""

    service_id: int
    ref_count: int
    stale: str
    firewall_mode: str
    service_ip: str
    service_locator: int
    vrf_id: int
    vnid: int
    rloc_status: str
    number_of_rlocs: int
    rlocs: dict[RlocAddress, Rloc]
    owner: str


_SERVICE = re.compile(r"Service Name\s*:\s*(\S+)")
_RLOC = re.compile(
    rf"(\*?)(\d+)\.\s+RLOC IP:\s*({CELL})\s+Weight:\s*({CELL})\s+Priority:\s*({CELL})"
)
_LABELS = {
    "Service ID": "service_id",
    "Ref count": "ref_count",
    "Stale": "stale",
    "Firewall mode": "firewall_mode",
    "Service IP": "service_ip",
    "Service Locator": "service_locator",
    "VRF ID": "vrf_id",
    "Vnid": "vnid",
    "RLOC Status": "rloc_status",
    "no.of rlocs": "number_of_rlocs",
    "Owner": "owner",
}
_INTEGERS = {
    "service_id",
    "ref_count",
    "service_locator",
    "vrf_id",
    "vnid",
    "number_of_rlocs",
}


def _rloc(match: re.Match[str]) -> Rloc:
    try:
        ip_address(match[3])
    except ValueError as exc:
        raise ValueError(f"Invalid RLOC IP: {match[0]}") from exc
    entry = Rloc(index=int(match[2]))
    if match[1]:
        entry["marker"] = match[1]
    if (weight := counter_value(match[4], match[0])) is not None:
        entry["weight"] = weight
    if (priority := counter_value(match[5], match[0])) is not None:
        entry["priority"] = priority
    return entry


def _detail(rows: list[str]) -> ServiceDetail:
    labels = []
    rlocs: dict[str, Rloc] = {}
    for row in rows:
        if match := _RLOC.fullmatch(row):
            add(rlocs, match[3], _rloc(match), row)
        else:
            labels.append(row)
    detail = cast(ServiceDetail, read_fields(labels, _LABELS, _INTEGERS, strict=True))
    if rlocs or detail.get("number_of_rlocs") == 0:
        detail["rlocs"] = rlocs
    if not detail:
        raise ValueError("Missing steering service attributes")
    return detail


def service_details(rows: list[str]) -> dict[str, ServiceDetail]:
    """Group detail blocks by service name."""
    return {
        name: _detail(lines) for name, lines in named_blocks(rows, _SERVICE).items()
    }
