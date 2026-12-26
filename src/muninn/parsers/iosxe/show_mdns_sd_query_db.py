"""Parse IOS-XE show mdns-sd query-db output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines, named_blocks
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._multicast import CELL, counter, unset
from muninn.patterns import MAC_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_query_db import (
        ShowMdnsSdQueryDbResultWithNulls,
    )


PtrName = Annotated[str, SchemaDoc("PTR name queried by the clients.")]
ClientMac = Annotated[str, SchemaDoc("Client MAC address.")]


class Query(TypedDict, total=False):
    """Query lifetime, location, and user role."""

    ttl: int
    location_id: str
    user_role: str


class ShowMdnsSdQueryDbResult(TypedDict):
    """Queries by PTR name, client MAC address, and VLAN ID."""

    ptr_names: dict[PtrName, dict[ClientMac, dict[VlanId, Query]]]


def _queries(lines: list[str], header: str) -> dict[str, dict[str, Query]]:
    clients: dict[str, dict[str, Query]] = {}
    has_ttl = "TTL" in header
    starts = [
        0,
        *(
            header.index(label)
            for label in ("TTL", "Vlan", "Location", "User")
            if label in header
        ),
    ]
    ttl_column = rf"(?P<ttl>{CELL})\s+" if has_ttl else ""
    pattern = re.compile(
        rf"(?P<mac>{MAC_ADDRESS})\s+{ttl_column}(?P<vlan>\d+)\s+"
        rf"(?P<location>{CELL})\s+(?P<role>{CELL})"
    )
    for line in lines:
        row = match_columns(pattern, line, starts)
        query = Query()
        if has_ttl and (ttl := counter(row["ttl"], line)) is not None:
            query["ttl"] = ttl
        if not unset(row["location"]):
            query["location_id"] = row["location"]
        if not unset(row["role"]):
            query["user_role"] = row["role"]
        add(clients.setdefault(row["mac"], {}), row["vlan"], query, line)
    return clients


@register(OS.CISCO_IOSXE, "show mdns-sd query-db")
class ShowMdnsSdQueryDbParser(
    BaseParser[ShowMdnsSdQueryDbResult, "ShowMdnsSdQueryDbResultWithNulls"]
):
    """Parse show mdns-sd query-db."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdQueryDbResult:
        """Use the heading to distinguish the two client table layouts."""
        lines = [
            line for line in cli_lines(output) if not SEPARATOR_DASH_RE.fullmatch(line)
        ]
        header = " ".join(lines[0].split()) if lines else ""
        if not re.fullmatch(r"Client MAC (TTL )?Vlan ID Location ID User Role", header):
            raise ValueError(f"Invalid query database heading: {header}")
        groups = named_blocks(lines[1:], re.compile(r"PTR Name:\s*(\S+)"))
        for name in groups:
            if unset(name):
                raise ValueError(f"Missing PTR name: PTR Name: {name}")
        return {
            "ptr_names": {
                name: _queries(body, lines[0]) for name, body in groups.items()
            }
        }
