"""Parse the shared Gaia IPv4 and IPv6 routing table layout."""

import re
from ipaddress import ip_address, ip_network
from typing import Annotated, TypedDict

from muninn.os import OS
from muninn.parsers._fields import populated
from muninn.parsers.checkpoint_gaia._gaia_fields import insert, number
from muninn.schema import InterfaceName, Prefix, SchemaDoc
from muninn.utils import canonical_interface_name

Protocol = Annotated[str, SchemaDoc("Route code as printed in the first column.")]
NextHop = Annotated[str, SchemaDoc("Next-hop IP address.")]


class Path(TypedDict, total=False):
    """Metrics and comment for a next hop."""

    cost: int
    age: int | str
    comment: str


class Route(TypedDict, total=False):
    """Direct connection or next hops through one interface."""

    directly_connected: bool
    comment: str
    via: dict[NextHop, Path]


Routes = dict[Prefix, dict[Protocol, dict[InterfaceName, Route]]]

_ROW = re.compile(
    r"(?P<code>\S+)\s+(?P<prefix>\S+/\d+)\s+"
    r"(?:is directly connected|via (?P<hop>[^,\s]+)),\s*(?P<interface>[^,\s]+)"
    r"(?:,\s*cost (?P<cost>[^,]+),\s*age (?P<age>\S+|(?i:not set|\(not set\))))?"
)


def _validate(match: re.Match[str], version: int) -> None:
    row = match[0]
    if not populated(match["code"]) or not populated(match["interface"]):
        raise ValueError(f"Missing route identifier: {row}")
    if bool(match["hop"]) != bool(match["cost"]):
        raise ValueError(f"Invalid route metrics: {row}")
    try:
        if ip_network(match["prefix"], strict=False).version != version:
            raise ValueError
        if match["hop"] and ip_address(match["hop"]).version != version:
            raise ValueError
    except ValueError as exc:
        raise ValueError(f"Invalid IPv{version} route: {row}") from exc


def _add(routes: Routes, match: re.Match[str]) -> Route | Path:
    name = canonical_interface_name(match["interface"], os=OS.CHECKPOINT_GAIA)
    interfaces = routes.setdefault(match["prefix"], {}).setdefault(match["code"], {})
    route = interfaces.setdefault(name, Route())
    if not match["hop"]:
        if "directly_connected" in route:
            raise ValueError(f"Duplicate connected route: {match[0]}")
        route["directly_connected"] = True
        return route
    path = Path()
    if populated(match["cost"]):
        path["cost"] = number(match["cost"], match[0])
    age = match["age"]
    if populated(age):
        path["age"] = int(age) if age.isdecimal() else age
    insert(route.setdefault("via", {}), match["hop"], path, match[0])
    return path


def parse_routes(rows: list[str], version: int) -> Routes:
    """Attach each indented comment to the path that immediately precedes it."""
    routes: Routes = {}
    previous: Route | Path | None = None
    legend = rows[0].lstrip().startswith("Codes:")
    for line in rows:
        row = line.strip()
        if (
            legend
            and not routes
            and re.fullmatch(r"(?:\s*Codes:\s+|\s+)\S+ - .+, \S+ - .+", line)
        ):
            continue
        if match := _ROW.fullmatch(row):
            _validate(match, version)
            previous = _add(routes, match)
        elif previous is not None and line.startswith(
            " " * (34 if version == 4 else 39)
        ):
            if populated(row):
                previous["comment"] = row
            previous = None
        else:
            raise ValueError(f"Invalid route row: {row}")
    if not routes:
        raise ValueError("Missing routes")
    return routes
