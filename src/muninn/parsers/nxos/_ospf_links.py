"""Common virtual and sham link interface rows."""

import re
from typing import TypedDict

from ._routing import fields, interface_name


class Link(TypedDict, total=False):
    """OSPF link attributes before the adjacency section."""

    area: str
    unnumbered_interface: str
    ip_address: str
    state: str
    network_type: str
    cost: int
    index: int
    transmit_delay_seconds: int
    neighbors: int
    flooding_to: int
    adjacent_with: int
    hello_interval: int
    dead_interval: int
    wait_interval: int
    retransmit_interval: int
    hello_timer_due: str
    authentication: str
    authentication_keychain: str
    keychain_state: str
    opaque_link_lsas: int
    opaque_link_lsas_checksum: str


_LINK = (
    r"Unnumbered interface using IP address of (?P<unnumbered_interface>\S+) "
    r"\((?P<ip_address>\S+)\)",
    r"Process ID (?P<process>\S+) VRF (?P<vrf>\S+), area (?P<area>\S+)",
    r"State (?P<state>[^,]+), Network type (?P<network_type>[^,]+), cost (?P<cost>\S+)",
    r"Index (?P<index>\S+), Transmit delay (?P<transmit_delay_seconds>\S+) sec",
    r"(?P<neighbors>\S+) Neighbors, flooding to (?P<flooding_to>\S+), "
    r"adjacent with (?P<adjacent_with>\S+)",
    r"Timer intervals: Hello (?P<hello_interval>\S+), Dead (?P<dead_interval>\S+), "
    r"Wait (?P<wait_interval>\S+), Retransmit (?P<retransmit_interval>\S+)",
    r"Hello timer due in (?P<hello_timer_due>\S+)",
    r"(?P<authentication>.+?) authentication(?:, using keychain "
    r"(?P<authentication_keychain>\S+) \((?P<keychain_state>.+)\))?",
    r"Number of opaque link LSAs: (?P<opaque_link_lsas>\S+), "
    r"checksum sum (?P<opaque_link_lsas_checksum>\S+)",
)


def link_fields(lines: list[str]) -> tuple[str, str, dict[str, object], list[str]]:
    """Separate interface details from optional adjacency rows."""
    start = next(
        (
            i
            for i, line in enumerate(lines)
            if re.fullmatch(r"Adjacency Information\s*:?", line)
        ),
        len(lines),
    )
    entry = fields(
        lines[:start],
        _LINK,
        unnumbered_interface=interface_name,
        cost=int,
        index=int,
        transmit_delay_seconds=int,
        neighbors=int,
        flooding_to=int,
        adjacent_with=int,
        hello_interval=int,
        dead_interval=int,
        wait_interval=int,
        retransmit_interval=int,
        opaque_link_lsas=int,
    )
    if "vrf" not in entry or "process" not in entry:
        raise ValueError(f"Missing OSPF process in {lines[:start]}")
    if entry.get("authentication") == "No":
        entry["authentication"] = "none"
    return str(entry.pop("vrf")), str(entry.pop("process")), entry, lines[start + 1 :]
