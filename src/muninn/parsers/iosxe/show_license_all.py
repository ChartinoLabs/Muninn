"""Parse ASA and IOS-XE show license all output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CpuLoad, add, cpu_load
from .show_license_status import LicenseStatusSections, parse_status
from .show_license_udi import (
    Role,
    SerialNumber,
    ShowLicenseUdiParser,
    ShowLicenseUdiResult,
)
from .show_license_usage import EntitlementTag, License, parse_usage

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_license_all import ShowLicenseAllResultWithNulls


LicenseField = Annotated[
    str,
    SchemaDoc(
        "Licensing field label in lowercase with words separated by underscores."
    ),
]
ReportCounter = Annotated[
    str,
    SchemaDoc(
        "Usage report counter label in lowercase with underscores in place of spaces."
    ),
]


class Authorization(TypedDict):
    """Authorization for one product role."""

    pid: str
    status: str


Authorizations = dict[SerialNumber, dict[Role, Authorization]]


class ShowLicenseAllResult(LicenseStatusSections):
    """Smart licensing, usage, products and reporting."""

    load: NotRequired[CpuLoad]
    usage_reporting: NotRequired[dict[LicenseField, str | int]]
    license_usage: NotRequired[dict[EntitlementTag, License]]
    product_information: ShowLicenseUdiResult
    agent_version: str
    license_reservation: NotRequired[str]
    authorizations: NotRequired[Authorizations]
    purchased_licenses: NotRequired[str]
    usage_report_summary: NotRequired[dict[ReportCounter, int]]


_TOTALS = re.compile(
    r"(Total Acknowledged Received|Total|Purged|Waiting for Ack|"
    r"Available to Report|Collecting Data):\s*(\d+)(?=,|\s|$)"
)


def parse_authorizations(lines: list[str], *, strict: bool = False) -> Authorizations:
    """Only the standalone command restricts the input to authorization rows."""
    entries: Authorizations = {}
    pending = None
    for raw in lines:
        line = raw.strip()
        if match := re.fullmatch(r"([^:]+): PID:([^,]+),SN:(\S+)", line):
            if pending:
                raise ValueError(f"Invalid authorization: {line}")
            pending = match
        elif line.startswith("Status: "):
            if not pending:
                raise ValueError(f"Missing authorization identity: {line}")
            role, pid, serial = pending.groups()
            entry = Authorization(pid=pid, status=line[8:])
            add(entries.setdefault(serial, {}), role, entry, pending[0])
            pending = None
        elif (strict and line) or re.match(r"[^:]+:\s*PID:", line):
            raise ValueError(f"Bad authorization: {line}")
    if pending or not entries:
        raise ValueError("Missing authorization status")
    return entries


def _summary(lines: list[str]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for raw in lines:
        line = raw.strip()
        if not line.startswith(
            ("Total:", "Total Acknowledged Received:", "Available to Report:")
        ):
            continue
        for label, value in _TOTALS.findall(line):
            key = label.lower().replace(" ", "_")
            if key in totals:
                raise ValueError(f"Repeated usage total: {label}")
            totals[key] = int(value)
    if len(totals) != 6:
        raise ValueError("Incomplete usage totals")
    return totals


def _details(lines: list[str], result: ShowLicenseAllResult) -> None:
    for raw in lines:
        line = raw.strip()
        if line.startswith("Smart Agent for Licensing: "):
            result["agent_version"] = line.partition(":")[2].strip()
        elif line.startswith("License reservation: "):
            result["license_reservation"] = line.partition(":")[2].strip()
        elif line == "No Purchase Information Available":
            result["purchased_licenses"] = line
        elif line == "Overall status:":
            result["authorizations"] = parse_authorizations(lines)
        elif line == "Usage Report Summary:":
            result["usage_report_summary"] = _summary(lines)


def _status(text: str, *, asa: bool) -> ShowLicenseAllResult:
    status = parse_status(text, asa=asa)
    load = status.pop("load", "")
    reporting = status.pop("usage_reporting", {})
    result = cast(ShowLicenseAllResult, status)
    if parsed := cpu_load(load):
        result["load"] = parsed
    if reporting:
        interval = reporting.pop("reporting_push_interval", None)
        result["usage_reporting"] = dict(reporting)
        if interval is not None:
            match = re.fullmatch(r"(\d+)\s+(?:days|\(no reporting\))", interval)
            if not match:
                raise ValueError(f"Invalid reporting push interval: {interval}")
            result["usage_reporting"]["reporting_push_interval_days"] = int(match[1])
    return result


@register(OS.CISCO_IOSXE, r"show license all")
class ShowLicenseAllParser(
    BaseParser[ShowLicenseAllResult, "ShowLicenseAllResultWithNulls"]
):
    """Parse license all data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseAllResult:
        """Extract the reported values."""
        return _parse_all(output, asa=False)


@register(OS.CISCO_ASA, "show license all")
class ShowAsaLicenseAllParser(
    BaseParser[ShowLicenseAllResult, "ShowLicenseAllResultWithNulls"]
):
    """Read ASA licensing sections with or without utility information."""

    tags = ShowLicenseAllParser.tags

    @classmethod
    def parse(cls, output: str) -> ShowLicenseAllResult:
        """Check all ASA section rows before returning the shared report."""
        rows = cli_lines(output)
        return _parse_all(
            "\n".join(row for row in rows if not re.fullmatch(r"=+", row)), asa=True
        )


def _asa_details(sections: dict[str, str], result: ShowLicenseAllResult) -> None:
    for line in sections["Product Information"].splitlines():
        if line and not line.startswith("UDI:"):
            raise ValueError(f"Unexpected product row: {line}")
    for line in sections["Agent Version"].splitlines():
        if not line or line == "Reservation Info":
            continue
        if (
            line.startswith("Smart Agent for Licensing: ")
            and "agent_version" not in result
        ):
            result["agent_version"] = line.partition(":")[2].strip()
        elif (
            line.startswith("License reservation: ")
            and "license_reservation" not in result
        ):
            result["license_reservation"] = line.partition(":")[2].strip()
        else:
            raise ValueError(f"Invalid licensing agent row: {line}")


def _parse_all(output: str, *, asa: bool) -> ShowLicenseAllResult:
    status, *parts = re.split(
        r"(?m)^(License Usage|Product Information|Agent Version)\s*$", output
    )
    sections = dict(zip(parts[::2], parts[1::2], strict=True))
    if len(sections) * 2 != len(parts) or not (
        sections.keys() >= {"Product Information", "Agent Version"}
    ):
        raise ValueError("Missing or repeated licensing section")
    result = _status(status, asa=asa)
    if usage := sections.get("License Usage"):
        result["license_usage"] = parse_usage(usage, asa=asa)["license_usage"]
    result["product_information"] = ShowLicenseUdiParser.parse(
        sections["Product Information"]
    )
    if asa:
        _asa_details(sections, result)
    else:
        _details(sections["Agent Version"].splitlines(), result)
    if "agent_version" not in result:
        raise ValueError("Missing licensing agent version")
    return result
