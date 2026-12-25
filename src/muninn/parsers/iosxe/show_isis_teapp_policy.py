"""Parse 'show isis teapp policy' on IOS-XE."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import (
    NUMBER,
    TAG,
    aligned_row,
    check_key,
    fields,
    interface,
    lines,
    number,
    sections,
    table_rows,
)
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, IsisInstance, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_teapp_policy import (
        ShowIsisTeappPolicyResultWithNulls,
    )


EndpointIp = Annotated[str, SchemaDoc("SR policy endpoint IP address.")]


class Policy(TypedDict):
    """Summary columns or detailed flags for a policy."""

    last_updated: NotRequired[str]
    metric: NotRequired[int]
    attributes: NotRequired[str]
    flags: NotRequired[int]
    spf_type: NotRequired[str]
    metric_mode: NotRequired[str]


class Endpoint(TypedDict, total=False):
    """System and policy interfaces for an endpoint."""

    level: str
    system_id: str
    interfaces: dict[InterfaceName, Policy]
    no_interface: Policy


class ShowIsisTeappPolicyResult(TypedDict):
    """Policy endpoints by IS-IS instance."""

    tags: dict[IsisInstance, dict[EndpointIp, Endpoint]]


_TITLE = "ISIS SR Policy Endpoints:"
_LEGEND = (
    "Codes: SS - Strict SPF, SP - Default SPF",
    "r - relative, a - absolute, c - constant, n - none",
    "Endpoint IP Level/System-ID Interface Metric Attributes Last Updated",
)
_ENDPOINT = re.compile(rf"({IPV4_ADDRESS}) - System-id: (\S+) level: (\S+)")
_DETAIL = re.compile(
    rf"(no interface|{INTERFACE_NAME}) - Flags: ({NUMBER}) "
    r"\(([^)]+)\) Metric-mode: (.+) Last update: (\S+)"
)
_ROW = re.compile(
    rf"(?:({IPV4_ADDRESS})\s+(?:(\S+)/(\S+)|--?)\s+)?"
    rf"({INTERFACE_NAME})\s+({NUMBER})\s+(\S+)\s+(\S+)"
)


def _add(entry: Endpoint, name: str, policy: Policy, row: str) -> None:
    if name == "no interface":
        fields(entry, row, no_interface=policy)
    else:
        policies = entry.setdefault("interfaces", {})
        key = interface(name)
        check_key(policies, key, row)
        policies[key] = policy


def _summary_rows(rows: list[str]) -> Iterator[str]:
    """Align short continuation rows with the interface heading."""
    data = [row for row in rows if " ".join(row.split()) not in _LEGEND[:2]]
    if not data:
        return
    header = data.pop(0)
    if " ".join(header.split()) != _LEGEND[2]:
        raise ValueError(f"Missing policy columns before {header}")
    columns = [
        header.index(label)
        for label in ("Endpoint", "Level", "Interface", "Metric", "Attributes", "Last")
    ]
    for row in table_rows(data, _ROW, columns, wrap_at=2):
        if re.match(rf"{INTERFACE_NAME}\s+", row) and not _ROW.fullmatch(row):
            offset = columns[2]
            starts = [index - offset for index in columns[2:]]
            row = aligned_row(row, _ROW, starts)
        yield row


def _summary(rows: list[str]) -> dict[str, Endpoint]:
    entries: dict[str, Endpoint] = {}
    current = None
    for row in _summary_rows(rows):
        match = _ROW.fullmatch(row)
        if not match:
            raise ValueError(f"Invalid SR policy: {row}")
        if match[1]:
            check_key(entries, match[1], row)
            current = Endpoint()
            fields(current, row, level=match[2], system_id=match[3])
            entries[match[1]] = current
        if current is None:
            raise ValueError(f"Missing endpoint: {row}")
        policy = Policy()
        fields(policy, row, attributes=match[6], last_updated=match[7])
        if match[5].isdecimal():
            policy["metric"] = int(match[5])
        _add(current, match[4], policy, row)
    return entries


def _endpoints(rows: list[str]) -> dict[str, Endpoint]:
    if not rows or not _ENDPOINT.fullmatch(rows[0]):
        return _summary(rows)
    entries: dict[str, Endpoint] = {}
    for header, block in sections(rows, _ENDPOINT):
        check_key(entries, header[1], header[0])
        entry = Endpoint()
        fields(entry, header[0], system_id=header[2], level=header[3])
        for row in block:
            match = _DETAIL.fullmatch(row)
            if not match:
                raise ValueError(f"Invalid policy details: {row}")
            policy = Policy()
            fields(
                policy,
                row,
                flags=number(match[2]),
                spf_type=match[3],
                metric_mode=match[4],
                last_updated=match[5],
            )
            # The summary legend explicitly lists "n - none" as a mode.
            if match[4].lower() == "none":
                policy["metric_mode"] = match[4]
            _add(entry, match[1], policy, row)
        entries[header[1]] = entry
    return entries


@register(
    OS.CISCO_IOSXE,
    rf"show isis teapp policy (?P<endpoint>{IPV4_ADDRESS})",
    doc_template="show isis teapp policy <endpoint>",
)
@register(OS.CISCO_IOSXE, "show isis teapp policy")
class ShowIsisTeappPolicyParser(
    BaseParser[ShowIsisTeappPolicyResult, "ShowIsisTeappPolicyResultWithNulls"]
):
    """Parser for 'show isis teapp policy'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisTeappPolicyResult:
        """Parse show isis teapp policy output."""
        tags: dict[str, dict[str, Endpoint]] = {}
        for header, rows in sections(
            (row for row in lines(output) if row != _TITLE), TAG
        ):
            check_key(tags, header[1], header[0])
            tags[header[1]] = _endpoints(rows)
        if not any(tags.values()):
            raise ValueError("Missing SR policies")
        return {"tags": tags}
