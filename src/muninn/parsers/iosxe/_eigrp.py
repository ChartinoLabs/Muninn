"""Shared IOS and IOS-XE EIGRP neighbor tables."""

import re
from collections.abc import Iterator
from typing import Annotated

from muninn.schema import SchemaDoc

AsNumber = Annotated[str, SchemaDoc("EIGRP autonomous system number.")]

_HEADER = re.compile(
    r"(?:IP-EIGRP|EIGRP-IPv[46](?::\(\d+\))?)"
    r"(?:\s+VR\((?P<vr>\S+)\)\s+Address-Family)?"
    r"\s+Neighbors for (?:AS\(\s*(?P<asn>\d+(?:\.\d+)?)\s*\)|process (?P<process>\d+))"
    r"(?:\s+VRF\((?P<vrf>[^)]*)\))?",
    re.IGNORECASE,
)


def unwrap_neighbors(output: str) -> str:
    """Move the continuation address between the handle and interface."""
    return re.sub(
        r"(?m)^[ \t]*(\d+)[ \t]+Link-local address:"
        r"([^\n]+)\n[ \t]*([\da-fA-F:]+)[ \t\r]*$",
        r"\1 \3 \2",
        output,
    )


def _is_heading(line: str) -> bool:
    return (
        not line
        or line.startswith(("Load for ", "Time source "))
        or bool(re.fullmatch(r"(?:\S*[#>]\s*)?(?:show .+)?", line, re.I))
        or line.split()
        in (
            "H Address Interface Hold Uptime SRTT RTO Q Seq".split(),
            "(sec) (ms) Cnt Num".split(),
        )
    )


def neighbor_lines(
    output: str, result: dict, *, named: bool = False
) -> Iterator[tuple[dict, str]]:
    """Select the neighbor table for each row using only printed AS and VRF keys."""
    # Named mode can wrap the VRF onto a separate line.
    output = re.sub(r"[ \t]*\r?\n[ \t]+VRF\(", " VRF(", output)
    table = result
    for raw in output.splitlines():
        line = raw.strip()
        if _is_heading(line):
            continue
        if header := _HEADER.fullmatch(line):
            scope = result
            if named and header["vr"]:
                scope = scope.setdefault("virtual_routers", {}).setdefault(
                    header["vr"], {}
                )
            if vrf := header["vrf"]:
                scope = scope.setdefault("vrfs", {}).setdefault(vrf, {})
            number = header["asn"] or header["process"]
            table = scope.setdefault("autonomous_systems", {}).setdefault(
                number, {"neighbors": {}}
            )
        else:
            yield table, line
