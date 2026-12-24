"""Smart Licensing status on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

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
    registration: NotRequired[dict[LicenseField, str]]
    license_authorization: NotRequired[dict[LicenseField, str]]
    license_conversion: NotRequired[dict[LicenseField, str]]


class ShowLicenseStatusResult(LicenseStatusSections):
    """Standalone licensing status report."""

    load: NotRequired[str]
    usage_reporting: NotRequired[dict[LicenseField, str]]


_SECTIONS = {
    "Utility": ("Status",),
    "Smart Licensing Using Policy": ("Status",),
    "Account Information": ("Smart Account", "Virtual Account"),
    "Data Privacy": (
        "Sending Hostname",
        "Callhome hostname privacy",
        "Smart Licensing hostname privacy",
        "Version privacy",
    ),
    "Transport": ("Type", "Cslu address", "Proxy", "VRF"),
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
    "Trust Code Installed": ("Active", "Standby", "Member"),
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
_TRUST = re.compile(r"(\S+): PID:([^,]+),SN:(\S+)\nINSTALLED on (.+)")
_PLACEHOLDERS = {"<empty>", "<none>", "None"}


def _trust_codes(lines: list[str]) -> dict[str, TrustCode]:
    codes: dict[str, TrustCode] = {}
    for index in range(0, len(lines), 2):
        match = _TRUST.fullmatch("\n".join(lines[index : index + 2]))
        if not match:
            msg = f"Invalid trust code: {lines[index]}"
            raise ValueError(msg)
        role, pid, serial, installed = match.groups()
        if serial in codes:
            msg = f"Duplicate trust code for {serial}"
            raise ValueError(msg)
        codes[serial] = TrustCode(role=role, pid=pid, installed_on=installed)
    return codes


def _fields(lines: list[str]) -> dict[str, str]:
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
        if value not in _PLACEHOLDERS:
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
    name: str, lines: list[str], result: ShowLicenseStatusResult
) -> None:
    if not lines:
        msg = f"Missing data for {name}"
        raise ValueError(msg)
    if name == "Trust Code Installed":
        result["trust_code_installed"] = _trust_codes(lines)
    elif name == "Policy":
        _parse_policy(lines, result)
    else:
        fields = _fields(lines)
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


def _is_section_data(section: str, line: str) -> bool:
    label, sep, _ = line.partition(":")
    if sep and label in _SECTIONS[section]:
        return True
    if section == "Policy":
        return line.endswith(" Attributes:")
    if section == "Trust Code Installed":
        return line.startswith("INSTALLED on ")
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
        result = ShowLicenseStatusResult()
        sections: dict[str, list[str]] = {}
        current = ""
        for raw in output.splitlines():
            line = raw.strip()
            name = line.removesuffix(":")
            if name in _SECTIONS:
                if name in sections:
                    msg = f"Duplicate licensing section: {name}"
                    raise ValueError(msg)
                current = name
                sections[name] = []
            elif not current:
                _parse_header(line, result)
            elif _is_section_data(current, line):
                sections[current].append(line)
        for name, lines in sections.items():
            _parse_section(name, lines, result)
        if "status" not in result.get("utility", {}):
            msg = "Missing licensing utility status"
            raise ValueError(msg)
        return result
