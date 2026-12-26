"""Interface headings and software control fields shared by QFP BQS reports."""

import re
from collections.abc import Iterator
from typing import Annotated, TypedDict

from muninn.os import OS
from muninn.parsers.iosxe._fields import CELL, blocks
from muninn.parsers.iosxe._security import NUMBER, has_value
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

Index = Annotated[str, SchemaDoc("Queue or schedule index on the interface.")]


class BqsInterface(TypedDict, total=False):
    """QFP location, interface handle, and reported queue or schedule count."""

    qfp: str
    if_h: int
    num_queues_schedules: int


class SoftwareControl(TypedDict, total=False):
    """Shared BQS software control fields."""

    parent_sid: str
    debug_name: str
    sw_flags: str
    sw_state: str
    port_uidb: int
    orig_min: int
    min: int
    min_qos: int
    min_dflt: int
    orig_max: int
    max: int
    max_qos: int
    max_dflt: int
    share: int
    plevel: int
    priority: int
    defer_obj_refcnt: int


def interfaces(rows: list[str]) -> Iterator[tuple[str, BqsInterface, list[str]]]:
    """Split BQS output at interface headings without relying on blank lines."""
    pattern = (
        rf"Interface:\s+(\S+)\s+QFP:(?:\s+({CELL}))?\s+if_h:(?:\s+{NUMBER})?"
        rf"\s+Num Queues/Schedules:\s*{NUMBER}?"
    )
    for i in range(1, len(rows)):
        if rows[i].startswith("QFP:") and re.fullmatch(
            r"Interface:\s+\S+", rows[i - 1]
        ):
            rows[i] = f"{rows[i - 1]} {rows[i]}"
            rows[i - 1] = ""
    rows = [row for row in rows if row]
    for header, body in blocks(rows, pattern):
        name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
        info = BqsInterface()
        if header[2] and has_value(header[2]):
            info["qfp"] = header[2]
        if header[3]:
            info["if_h"] = int(header[3])
        if header[4]:
            info["num_queues_schedules"] = int(header[4])
        yield name, info, body


def specifics(
    rows: list[str], kind: str, label: str, detail: str
) -> Iterator[tuple[re.Match[str], str | None, list[str] | None, list[str] | None]]:
    """Read the index and control heading for each queue or schedule."""
    pattern = rf"Index\s+(\d+)\s+\({label}:\s*({CELL}?),\s+Name:\s*({CELL}?)\)"
    for heading, body in blocks(rows, f"{kind} specifics:"):
        index = re.fullmatch(pattern, body[0]) if body else None
        if not index:
            raise ValueError(f"Missing BQS index: {body[0] if body else heading[0]}")
        if len(body) == 1:
            yield index, None, None, None
            continue
        title = body[1]
        control = re.fullmatch(r"(?:(\S+) )?Software Control Info:", title)
        if not control and title != detail:
            raise ValueError(f"Expected BQS software control info: {title}")
        start = body.index(detail) if detail in body else len(body)
        control_type = control[1] if control and has_value(control[1]) else None
        settings = body[2:start] if control else None
        details = body[start + 1 :] if start < len(body) else None
        yield index, control_type, settings, details
