"""Smart Licensing status on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._columns import is_unset

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_license_status import ShowLicenseStatusResultWithNulls


LicenseField = Annotated[
    str,
    SchemaDoc(
        "Licensing field label in lowercase with words separated by underscores."
    ),
]
LicenseCategory = Annotated[
    str, SchemaDoc("License category from the reporting policy heading.")
]
RequirementName = Annotated[
    str,
    SchemaDoc(
        "Reporting requirement label in lowercase with underscores in place of spaces."
    ),
]
SerialNumber = Annotated[str, SchemaDoc("Product serial number.")]


class TrustCode(TypedDict):
    """Trust code installation for a stack member."""

    role: str
    pid: str
    installed_on: str
    valid_on: NotRequired[str]
    expired_on: NotRequired[str]
    trust_code_type: NotRequired[str]
    attributes: NotRequired[str]


class ReportingRequirement(TypedDict):
    """Reporting interval and its policy source."""

    days: int
    source: str


class LicenseStatusSections(TypedDict):
    """Smart Licensing sections and per-device trust codes."""

    time_source: NotRequired[str]
    smart_licensing: NotRequired[str]
    utility: NotRequired[dict[LicenseField, str]]
    smart_licensing_using_policy: NotRequired[dict[LicenseField, str]]
    account_information: NotRequired[dict[LicenseField, str]]
    data_privacy: NotRequired[dict[LicenseField, str]]
    transport: NotRequired[dict[LicenseField, str]]
    policy: NotRequired[dict[LicenseField, str]]
    policy_attributes: NotRequired[
        dict[LicenseCategory, dict[RequirementName, ReportingRequirement]]
    ]
    trust_code_installed: NotRequired[dict[SerialNumber, TrustCode]]
    trust_code_installed_on: NotRequired[str]
    registration: NotRequired[dict[LicenseField, str]]
    license_authorization: NotRequired[dict[LicenseField, str]]
    license_conversion: NotRequired[dict[LicenseField, str]]


class ShowLicenseStatusResult(LicenseStatusSections):
    """Standalone licensing status report."""

    load: NotRequired[str]
    usage_reporting: NotRequired[dict[LicenseField, str]]


# Printed under "Proxy:" when a proxy is set.
_PROXY_LABELS = ("Address", "Port", "Username", "Password")
_SECTIONS = {
    "Utility": ("Status",),
    "Smart Licensing Using Policy": ("Status", "Reporting Mode"),
    "Account Information": ("Smart Account", "Virtual Account"),
    "Data Privacy": (
        "Sending Hostname",
        "Callhome hostname privacy",
        "Smart Licensing hostname privacy",
        "Version privacy",
    ),
    "Transport": ("Type", "URL", "Cslu address", "Proxy", *_PROXY_LABELS, "VRF"),
    "Policy": (
        "Policy in use",
        "Policy name",
        "Reporting ACK required",
        "First report requirement (days)",
        "Reporting frequency (days)",
        "Report on change (days)",
    ),
    "Miscellaneous": ("Custom Id",),
    "Usage Reporting": (
        "Last ACK received",
        "Next ACK deadline",
        "Reporting push interval",
        "Next ACK push check",
        "Next report push",
        "Last report push",
        "Last report file write",
    ),
    "Trust Code Installed": (
        "Active",
        "Standby",
        "Member",
        "Trust Code Type",
        "Attributes",
    ),
    "Registration": (
        "Status",
        "Smart Account",
        "Virtual Account",
        "Export-Controlled Functionality",
        "Initial Registration",
        "Last Renewal Attempt",
        "Next Renewal Attempt",
        "Registration Expires",
    ),
    "License Authorization": (
        "Status",
        "Last Communication Attempt",
        "Next Communication Attempt",
        "Communication Deadline",
    ),
    "License Conversion": (
        "Automatic Conversion Enabled",
        "Status",
        "Last Data Push",
        "Last File Export",
    ),
    "Export Authorization Key": ("Features Authorized",),
}
_TRUST_DEVICE = re.compile(r"(\S+): PID:([^,]+),SN:(\S+)")
_TRUST_DATES = re.compile(r"INSTALLED on (\S+(?: \S+)*)(?:\s{2,}Valid on (.+))?")
# Trust Code Installed: Dec 03 08:23:45 2021 UTC
# Trust Code Installed:    Trust Code Type: CSSM
_TRUST_LINE = re.compile(r"Trust Code Installed:\s+(.+)")
_PLACEHOLDERS = {"<empty>", "<none>", "None"}


def _trust_detail(line: str, code: TrustCode) -> None:
    """Read a line that follows the installation date of a trust code."""
    if line.startswith("Expired on "):
        code["expired_on"] = line.removeprefix("Expired on ")
        return
    label, _, value = line.partition(":")
    value = value.strip()
    if value in _PLACEHOLDERS:
        return
    if label == "Trust Code Type":
        code["trust_code_type"] = value
    elif label == "Attributes":
        code["attributes"] = value


def _trust_codes(lines: list[str]) -> dict[str, TrustCode]:
    codes: dict[str, TrustCode] = {}
    device: tuple[str, ...] = ()
    code: TrustCode | None = None
    for line in lines:
        dates = _TRUST_DATES.fullmatch(line)
        if bool(device) != bool(dates):
            msg = f"Invalid trust code: {line}"
            raise ValueError(msg)
        if dates:
            role, pid, serial = device
            code = codes[serial] = TrustCode(role=role, pid=pid, installed_on=dates[1])
            if dates[2]:
                code["valid_on"] = dates[2]
            device = ()
        elif match := _TRUST_DEVICE.fullmatch(line):
            device = match.groups()
            if device[2] in codes:
                msg = f"Duplicate trust code for {device[2]}"
                raise ValueError(msg)
        elif code:
            _trust_detail(line, code)
    if device:
        msg = f"Missing installation date for {device[2]}"
        raise ValueError(msg)
    return codes


def _transport(lines: list[str]) -> list[str]:
    """Name each proxy setting after its heading, as in `Proxy Address`."""
    named: list[str] = []
    for line in lines:
        if line.partition(":")[0] in _PROXY_LABELS:
            if named and named[-1] == "Proxy:":
                named.pop()
            line = f"Proxy {line}"
        named.append(line)
    return named


def _fields(lines: list[str], *, asa: bool = False) -> dict[str, str]:
    fields: dict[str, str] = {}
    seen: set[str] = set()
    remaining = iter(lines)
    for line in remaining:
        label, sep, value = line.partition(":")
        value = value.strip()
        if not value and label in {"Proxy", "VRF", "Features Authorized"}:
            value = next(remaining, "")
            if ":" in value:
                msg = f"Missing value for {label}"
                raise ValueError(msg)
        if not sep or not label or not value or value.endswith(":"):
            msg = f"Invalid licensing field: {line}"
            raise ValueError(msg)
        key = label.lower().replace(" ", "_").replace("-", "_")
        if key in seen:
            msg = f"Duplicate licensing field: {label}"
            raise ValueError(msg)
        seen.add(key)
        if value not in _PLACEHOLDERS and not (asa and is_unset(value)):
            fields[key] = value
    return fields


def _requirements(lines: list[str]) -> dict[str, ReportingRequirement]:
    requirements: dict[str, ReportingRequirement] = {}
    for line in lines:
        match = re.fullmatch(r"(.+) \(days\): (\d+) \(([^)]+)\)", line)
        if not match:
            msg = f"Invalid reporting requirement: {line}"
            raise ValueError(msg)
        label, days, source = match.groups()
        key = label.lower().replace(" ", "_")
        if key in requirements:
            msg = f"Duplicate reporting requirement: {label}"
            raise ValueError(msg)
        requirements[key] = ReportingRequirement(days=int(days), source=source)
    return requirements


def _parse_policy(lines: list[str], result: ShowLicenseStatusResult) -> None:
    """Keep reporting requirements separate for each license category."""
    categories: dict[str, list[str]] = {}
    general: list[str] = []
    current = general
    for line in lines:
        if line.endswith(" Attributes:"):
            name = line.removesuffix(" Attributes:")
            if name in categories:
                msg = f"Duplicate policy category: {name}"
                raise ValueError(msg)
            current = categories[name] = []
        else:
            current.append(line)
    if fields := _fields(general):
        result["policy"] = fields
    if categories:
        result["policy_attributes"] = {
            key: _requirements(rows) for key, rows in categories.items()
        }


def _parse_section(
    name: str, lines: list[str], result: ShowLicenseStatusResult, *, asa: bool
) -> None:
    if not lines:
        msg = f"Missing data for {name}"
        raise ValueError(msg)
    if name == "Trust Code Installed":
        result["trust_code_installed"] = _trust_codes(lines)
    elif name == "Policy":
        _parse_policy(lines, result)
    else:
        fields = _fields(_transport(lines) if name == "Transport" else lines, asa=asa)
        if fields:
            key = name.lower().replace(" ", "_")
            if name in {"Miscellaneous", "Export Authorization Key"}:
                msg = f"Unsupported licensing section: {name}"
                raise ValueError(msg)
            cast(dict[str, object], result)[key] = fields


def _parse_header(line: str, result: ShowLicenseStatusResult) -> None:
    for prefix, key in (
        ("Load for ", "load"),
        ("Time source is ", "time_source"),
        ("Smart Licensing is ", "smart_licensing"),
    ):
        if line.startswith(prefix) and key not in result:
            cast(dict[str, object], result)[key] = line.removeprefix(prefix)
            return


def _parse_trust_line(
    value: str, sections: dict[str, list[str]], result: ShowLicenseStatusResult
) -> str:
    """Read the value beside the trust code heading. Returns the section it starts."""
    if value.startswith("Trust Code Type:"):
        # Each device below prints its own type.
        sections["Trust Code Installed"] = []
        return "Trust Code Installed"
    if value not in _PLACEHOLDERS:
        result["trust_code_installed_on"] = value
    return ""


def _is_section_data(section: str, line: str) -> bool:
    label, sep, _ = line.partition(":")
    if sep and label in _SECTIONS[section]:
        return True
    if section == "Policy":
        return line.endswith(" Attributes:")
    if section == "Trust Code Installed":
        return line.startswith(("INSTALLED on ", "Expired on "))
    return line in {"Not Configured", "<none>"}


@register(OS.CISCO_IOSXE, "show license status")
class ShowLicenseStatusParser(
    BaseParser[ShowLicenseStatusResult, "ShowLicenseStatusResultWithNulls"]
):
    """Parse policy and registration reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseStatusResult:
        """Parse the report header and labeled sections."""
        return parse_status(output)


def _asa_detail(section: str, line: str) -> bool:
    label = line.partition(":")[0]
    if section == "License Authorization" and label == "Evaluation Period Remaining":
        return True
    return (
        section in {"Registration", "License Authorization"}
        and label == "Failure reason"
    )


def _validate_header(line: str, result: ShowLicenseStatusResult, *, asa: bool) -> None:
    if asa and (
        not line.startswith("Smart Licensing is ") or "smart_licensing" in result
    ):
        raise ValueError(f"Invalid licensing header: {line}")


def parse_status(output: str, *, asa: bool = False) -> ShowLicenseStatusResult:
    """ASA can omit Utility and reports renewal and communication failures."""
    result = ShowLicenseStatusResult()
    sections: dict[str, list[str]] = {}
    current = ""
    for raw in output.splitlines():
        line = raw.strip()
        name = line.removesuffix(":")
        if not line or line == "Smart Licensing Status" or re.fullmatch(r"=+", line):
            continue
        if name in _SECTIONS:
            if name in sections:
                msg = f"Duplicate licensing section: {name}"
                raise ValueError(msg)
            current = name
            sections[name] = []
        elif match := _TRUST_LINE.fullmatch(line):
            current = _parse_trust_line(match[1], sections, result)
        elif not current:
            _validate_header(line, result, asa=asa)
            _parse_header(line, result)
        elif _is_section_data(current, line) or (asa and _asa_detail(current, line)):
            sections[current].append(line)
        elif asa:
            raise ValueError(f"Invalid licensing row: {line}")
    _apply_sections(sections, result, asa=asa)
    return result


def _apply_sections(
    sections: dict[str, list[str]], result: ShowLicenseStatusResult, *, asa: bool
) -> None:
    for name, lines in sections.items():
        _parse_section(name, lines, result, asa=asa)
    if not asa and "status" not in result.get("utility", {}):
        msg = "Missing licensing utility status"
        raise ValueError(msg)
