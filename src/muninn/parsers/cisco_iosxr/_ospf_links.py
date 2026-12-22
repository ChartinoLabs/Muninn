"""Virtual links and sham links."""

import re
from typing import Annotated, Required, TypedDict

from muninn.os import OS
from muninn.patterns import IPV4_ADDRESS
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

from ._ospf import fields, insert, logical_lines, sections

VrfKey = Annotated[str, SchemaDoc("VRF name or `default` when no VRF name is shown.")]
ProcessId = Annotated[str, SchemaDoc("OSPF process name or number.")]
LinkName = Annotated[str, SchemaDoc("OSPF sham or virtual link name.")]


class Link(TypedDict, total=False):
    """OSPF link attributes."""

    area: str
    source_address: str
    if_index: int
    transit_area: str
    interface: str
    cost: int
    transmit_delay_seconds: int
    state: str
    nsf: str
    last_nsf_restart: str
    hello: int
    dead: int
    wait: int
    retransmit: int
    hello_due: str
    youngest_key_id: int
    do_not_age: str
    dcbitless_lsa: int
    status: Required[str]
    address: str
    router_id: str
    demand_circuit: bool
    authentication: str
    authentication_status: str


_LINK = {
    "Area ": (
        rf"(?P<area>[^,\s]+)(?:, source address (?P<source_address>{IPV4_ADDRESS}))?"
    ),
    "IfIndex =": r"(?P<if_index>\d+)",
    "Transit area ": (
        r"(?P<transit_area>[^,\s]+)"
        r"(?:, via interface (?P<interface>[^,\s]+)"
        r"(?:, Cost of using (?P<cost>\d+))?)?"
    ),
    "Transmit Delay is ": (
        r"(?P<transmit_delay_seconds>\d+) sec(?:, State (?P<state>[^,]+))?"
    ),
    "Non-Stop Forwarding (NSF) ": (
        r"(?P<nsf>[^,\s]+)(?:, last NSF restart (?P<last_nsf_restart>\S+) ago)?"
    ),
    "Timer intervals configured,": (
        r"Hello (?P<hello>\d+)"
        r"(?:, Dead (?P<dead>\d+)"
        r"(?:, Wait (?P<wait>\d+)"
        r"(?:, Retransmit (?P<retransmit>\d+))?)?)?"
    ),
    "Hello due in ": r"(?P<hello_due>\S+)",
    "Youngest key id is ": r"(?P<youngest_key_id>\d+)",
    "DoNotAge LSA ": (
        r"(?P<do_not_age>.+?)(?: Run as demand circuit)? \(Number of"
        r" DCbitless LSA is (?P<dcbitless_lsa>\d+)\)\.(?:, Cost of using "
        r"(?P<cost>\d+))?"
    ),
}


class Links(TypedDict):
    """Links by VRF, process and link name."""

    vrfs: dict[VrfKey, dict[ProcessId, dict[LinkName, Link]]]


def _link(row: re.Match[str], body: list[str]) -> Link:
    entry = fields(Link, body, _LINK)
    if "interface" in entry:
        entry["interface"] = canonical_interface_name(
            entry["interface"], os=OS.CISCO_IOSXR
        )
    for line in body:
        if (
            line == "Run as demand circuit"
            or line.startswith("DoNotAge LSA ")
            and " Run as demand circuit " in line
        ):
            entry["demand_circuit"] = True
        if auth := re.match(
            r"([A-Za-z][\w -]*) authentication (?:is )?([^,;\s]+)", line
        ):
            if "authentication" in entry:
                raise ValueError("Duplicate link authentication")
            entry["authentication"], entry["authentication_status"] = auth.groups()
    if len(entry) == 0:
        raise ValueError("Empty OSPF link")
    entry["status"] = row[4]
    if row[2] == "address":
        entry["address"] = row[3]
    else:
        entry["router_id"] = row[3]
    return entry


def parse_links(output: str, kind: str) -> Links:
    """Read named links below each process."""
    result = Links(vrfs={})
    lines = logical_lines(output)
    for header, body in sections(
        lines, kind + " Links for", kind + r" Links for OSPF ([^,\s]+)(?:, VRF (\S+))?"
    ):
        links: dict[str, Link] = {}
        insert(result["vrfs"].setdefault(header[2] or "default", {}), header[1], links)
        for row, data in sections(
            body,
            kind + " Link ",
            kind + rf" Link (\S+) to (address|router) ({IPV4_ADDRESS}) is (.+)",
        ):
            insert(
                links,
                canonical_interface_name(row[1], os=OS.CISCO_IOSXR),
                _link(row, data),
            )
    if not result["vrfs"]:
        raise ValueError("No link sections")
    return result
