"""Parse show license tech support on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import TimedHeader, timed_header
from muninn.parsers.iosxe._fields import add, number_fields
from muninn.parsers.iosxe._security import NUMBER, Lines, is_reported
from muninn.parsers.iosxe.show_license_status import (
    LicenseCategory,
    LicenseField,
    ReportingRequirement,
    RequirementName,
    SerialNumber,
)
from muninn.parsers.iosxe.show_license_udi import Device
from muninn.parsers.iosxe.show_license_usage import EntitlementTag, License
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_license_tech_support import (
        ShowLicenseTechSupportResultWithNulls,
    )

Handle = Annotated[str, SchemaDoc("License usage handle.")]
Role = Annotated[str, SchemaDoc("Product role in the HA system.")]
Job = Annotated[str, SchemaDoc("Scheduled job name.")]
Operation = Annotated[str, SchemaDoc("Licensing communication operation.")]
Parameter = Annotated[str, SchemaDoc("Agent parameter as printed.")]
Feature = Annotated[str, SchemaDoc("Enforced license name.")]


class Identity(TypedDict):
    """Member identity and optional trust or reservation details."""

    pid: str
    installed_on: NotRequired[str]
    valid_on: NotRequired[str]
    expired_on: NotRequired[str]
    trust_code_type: NotRequired[str]
    reservation_status: NotRequired[str]


class Product(TypedDict):
    """Local product and HA members keyed by role and serial."""

    device: Device
    ha_udi: NotRequired[dict[Role, dict[SerialNumber, Identity]]]


class Measurement(TypedDict):
    """Entitlement measurement and report numbers."""

    interval: str
    current_value: NotRequired[int]
    current_report: NotRequired[int]
    previous: NotRequired[int]


class Usage(License):
    """License handle with request, authorization, and measurement details."""

    entitlement_tag: str
    status_time: NotRequired[str]
    sync_overdue_deadline: NotRequired[str]
    request_time: NotRequired[str]
    day_0_verification: NotRequired[str]
    authorized_count: NotRequired[int]
    out_of_compliance_count: NotRequired[int]
    insufficient_count: NotRequired[int]
    no_license: NotRequired[int]
    entitlement: NotRequired[Measurement]
    soft_enforced: NotRequired[bool]


class Communication(TypedDict, total=False):
    """Attempts and most recent results for one operation."""

    total: int
    success: int
    fail: int
    ongoing_failure_overall: int
    ongoing_failure_communication: int
    last_response: NotRequired[str]
    failure_reason: NotRequired[str]
    last_success_time: NotRequired[str]
    last_failure_time: NotRequired[str]


class Enforcement(TypedDict):
    """Reported usage and compliance counts."""

    description: str
    reported_in_use_count: NotRequired[int]
    reported_on: str
    total_authorized_count: NotRequired[int]
    total_out_of_compliance_count: NotRequired[int]
    subscription_expired: NotRequired[int]
    insufficient_count: NotRequired[int]
    no_license: NotRequired[int]
    unknown_reason: NotRequired[int]


class UsageSummary(TypedDict):
    """Report counters, including separately printed parenthetical counts."""

    total: NotRequired[int]
    purged: NotRequired[int]
    purged_parenthetical: NotRequired[int]
    total_acknowledged_received: NotRequired[int]
    waiting_for_ack: NotRequired[int]
    waiting_for_ack_parenthetical: NotRequired[int]
    available_to_report: NotRequired[int]
    collecting_data: NotRequired[int]
    maximum_display: NotRequired[int]
    in_storage: NotRequired[int]
    mia: NotRequired[int]
    mia_parenthetical: NotRequired[int]
    report_module_status: str


class Mapping(TypedDict):
    """Enforced licenses on one product."""

    pid: str
    licenses: dict[Feature, list[str]]


class Trust(TypedDict):
    """Trust data for a local or HA product."""

    pid: NotRequired[str]
    serial: NotRequired[str]
    state: NotRequired[int | str]
    status: str
    trust_id: NotRequired[str]


class ShowLicenseTechSupportResult(TimedHeader):
    """Smart licensing status, usage, communications, and agent diagnostics."""

    smart_licensing: str
    license_conversion: NotRequired[dict[LicenseField, str | int | bool]]
    utility: dict[LicenseField, str | int | bool]
    smart_licensing_using_policy: dict[LicenseField, str | int | bool]
    account_information: NotRequired[dict[LicenseField, str | int | bool]]
    data_privacy: dict[LicenseField, str | int | bool]
    transport: dict[LicenseField, str | int | bool]
    policy: NotRequired[dict[LicenseField, str | int | bool]]
    policy_v2: NotRequired[dict[LicenseField, str | int | bool]]
    policy_attributes: NotRequired[
        dict[LicenseCategory, dict[RequirementName, ReportingRequirement]]
    ]
    usage_reporting: dict[LicenseField, str | int | bool]
    trust_code_installed_on: NotRequired[str]
    trust_code_type: NotRequired[str]
    trust_code_installed: NotRequired[dict[Role, dict[SerialNumber, Identity]]]
    secondary_signing_cert: NotRequired[int]
    license_usage: dict[Handle, Usage]
    product_information: Product
    agent_version: str
    current_time: str
    upcoming_scheduled_jobs: dict[Job, str]
    communication_level_allowed: str
    overall_state: NotRequired[str]
    communication_statistics: dict[Operation, Communication]
    production_cert: bool
    certificate_status: str
    ha_info: dict[LicenseField, str | int | bool]
    license_reservation: str
    overall_status: dict[Role, dict[SerialNumber, Identity]]
    specified_license_reservations: list[str]
    purchased_licenses: NotRequired[str]
    last_reporting_not_required: NotRequired[str]
    enforcement_generated_on: NotRequired[str]
    enforcement_status: NotRequired[dict[EntitlementTag, Enforcement]]
    usage_report_summary: NotRequired[UsageSummary]
    telemetry_report_summary: NotRequired[dict[LicenseField, str | int | bool]]
    device_telemetry_report_summary: NotRequired[dict[LicenseField, str | int | bool]]
    product_analytics_report_summary: NotRequired[dict[LicenseField, str | int | bool]]
    other_info: dict[Parameter, str | int | bool]
    local_device: NotRequired[Trust]
    trust: NotRequired[dict[SerialNumber, list[Trust]]]
    platform_pid: str
    total_licenses_found: NotRequired[int]
    enforced_licenses: dict[SerialNumber, Mapping]


def _present(value: str) -> bool:
    return is_reported(value) and value not in {"<empty>", "<none>"}


def _scalar(value: str) -> str | int | bool:
    if value in {"True", "False"}:
        return value == "True"
    return int(value) if value.isdecimal() else value


def _key(label: str) -> str:
    return label.lower().replace(" ", "_").replace("-", "_")


_COUNTS = {
    "count",
    "authorized_count",
    "out_of_compliance_count",
    "insufficient_count",
    "no_license",
    "port",
    "sync_overdue_interval",
    "sync_retry_interval",
    "grace_period",
    "on_going_reporting_interval",
    "reports_on_disk",
    "total_current_telemetry_reports",
    "total_current_product_analytics_reports",
}


def _fields(lines: Lines, labels: str) -> dict[str, str | int | bool]:
    fields: dict[str, str | int | bool] = {}
    seen: set[str] = set()
    while row := lines.take(rf"({labels}):\s*(.*)"):
        key = _key(row[1])
        if key in seen:
            raise ValueError(f"Repeated licensing field: {row[0]}")
        seen.add(key)
        if _present(row[2]):
            if key in _COUNTS and not row[2].isdecimal():
                raise ValueError(f"Invalid count: {row[0]}")
            if key in _COUNTS or key in {
                "automatic_conversion_enabled",
                "server_identity_check",
                "no_enforcement",
                "rmf",
                "cf",
                "message_flow_allowed",
            }:
                fields[key] = _scalar(row[2])
            else:
                fields[key] = row[2]
    return fields


def _transport(lines: Lines) -> dict[str, str | int | bool]:
    fields = _fields(lines, "Type|URL|Cslu address")
    if lines.take("Proxy:"):
        proxy = _fields(lines, "Address|Port|Username|Password")
        fields.update({f"proxy_{k}": v for k, v in proxy.items()})
    fields.update(_fields(lines, "Server Identity Check|VRF|IP Mode|Trust Point"))
    return fields


def _policy(lines: Lines, result: ShowLicenseTechSupportResult) -> None:
    if lines.take("PolicyV2:"):
        result["policy_v2"] = _fields(
            lines,
            "Policy in use|Policy name|Sync Overdue Interval|"
            "Sync Retry Interval|Grace Period|"
            "On Going Reporting Interval|No Enforcement",
        )
        return
    lines.expect("Policy:")
    result["policy"] = _fields(
        lines, "Policy in use|Policy name|Reporting ACK required"
    )
    while category := lines.take(r"(.+) Attributes:"):
        requirements: dict[str, ReportingRequirement] = {}
        while row := lines.take(r"(.+) \(days\): (\d+) \(([^)]+)\)"):
            requirement = ReportingRequirement(days=int(row[2]), source=row[3])
            add(requirements, _key(row[1]), requirement, row[0])
        if not requirements:
            raise ValueError(f"Missing requirements: {lines.next_line}")
        add(
            result.setdefault("policy_attributes", {}),
            category[1],
            requirements,
            category[0],
        )


def _reporting(lines: Lines) -> dict[str, str | int | bool]:
    fields = _fields(lines, "Last ACK received|Next ACK deadline")
    interval = lines.expect(
        rf"Reporting push interval: {NUMBER}\s+(days|\(no reporting\)) "
        rf"State\({NUMBER}\) InPolicy\({NUMBER}\)"
    )
    key = "reporting_push_interval"
    if interval[2] == "days":
        key += "_days"
    else:
        fields["reporting_mode"] = interval[2].strip("()")
    if interval[1]:
        fields[key] = int(interval[1])
    if interval[3]:
        fields["state"] = int(interval[3])
    if interval[4]:
        fields["in_policy"] = int(interval[4])
    fields.update(
        _fields(
            lines,
            "Next ACK push check|Next report push|Last report push|"
            "Last report file write",
        )
    )
    return fields


def _identity(lines: Lines, pid: str) -> Identity:
    entry = Identity(pid=pid)
    if date := lines.take(r"INSTALLED on (.+?)(?:\s+Valid on (.+))?"):
        entry["installed_on"] = date[1]
        if date[2]:
            entry["valid_on"] = date[2]
    if valid := lines.take("Valid on (.+)"):
        add(cast(dict, entry), "valid_on", valid[1], valid[0])
    if expiry := lines.take("Expired on (.+)"):
        entry["expired_on"] = expiry[1]
    if code := lines.take("Trust Code Type: (.+)"):
        entry["trust_code_type"] = code[1]
        lines.take("Attributes: <none>")
    if status := lines.take("Reservation status: (.+)"):
        entry["reservation_status"] = status[1]
        lines.take("Request code: <none>")
        lines.take("Last return code: <none>")
        lines.take("Last Confirmation code: <none>")
        lines.take("Reservation authorization code: <none>")
    return entry


def _members(lines: Lines) -> dict[str, dict[str, Identity]]:
    members: dict[str, dict[str, Identity]] = {}
    while row := lines.take(r"(\S+):\s*PID:([^,]+),SN:(\S+)"):
        add(members.setdefault(row[1], {}), row[3], _identity(lines, row[2]), row[0])
    return members


def _trust_codes(lines: Lines, result: ShowLicenseTechSupportResult) -> None:
    if not (header := lines.take(r"Trust Code Installed:\s*(.*)")):
        return
    if any(
        k in result
        for k in (
            "trust_code_installed",
            "trust_code_type",
            "trust_code_installed_on",
            "secondary_signing_cert",
        )
    ):
        raise ValueError(f"Repeated trust code: {header[0]}")
    if header[1].startswith("Trust Code Type:"):
        lines.rows.appendleft(header[1])
    elif _present(header[1]):
        result["trust_code_installed_on"] = header[1]
    if code := lines.take("Trust Code Type: (.+)"):
        result["trust_code_type"] = code[1]
    lines.take("Attributes: <none>")
    if members := _members(lines):
        result["trust_code_installed"] = members
    if (cert := lines.number(r"Secondary Signing Cert: (.+)")) is not None:
        result["secondary_signing_cert"] = cert


def _status(lines: Lines, result: ShowLicenseTechSupportResult) -> None:
    result["smart_licensing"] = lines.expect("Smart Licensing is (.+)")[1]
    if lines.take("License Conversion:"):
        result["license_conversion"] = _fields(
            lines, "Automatic Conversion Enabled|Last Data Push|Last File Export"
        )
    if lines.take("Export Authorization Key:"):
        lines.expect("Features Authorized:")
        lines.expect("<none>")
    lines.expect("Utility:")
    result["utility"] = _fields(lines, "Status")
    lines.expect("Smart Licensing Using Policy:")
    result["smart_licensing_using_policy"] = _fields(lines, "Status|Reporting Mode")
    if lines.take("Account Information:"):
        if accounts := _fields(lines, "Smart Account|Virtual Account"):
            result["account_information"] = accounts
    lines.expect("Data Privacy:")
    result["data_privacy"] = _fields(
        lines,
        "Sending Hostname|Callhome hostname privacy|"
        "Smart Licensing hostname privacy|Version privacy",
    )
    lines.expect("Transport:")
    result["transport"] = _transport(lines)
    if lines.take("Miscellaneous:"):
        lines.expect("Custom Id: <empty>")
    _policy(lines, result)
    lines.expect("Usage Reporting:")
    result["usage_reporting"] = _reporting(lines)
    _trust_codes(lines, result)


def _usage(lines: Lines) -> dict[str, Usage]:
    usage: dict[str, Usage] = {}
    while handle := lines.take(r"Handle: (\d+)"):
        fields = _fields(
            lines,
            "License|Entitlement Tag|Description|Count|Version|Status|"
            "Authorized Count|Out-Of-Compliance Count|Insufficient Count|No license|"
            "Sync Overdue Deadline|Status time|Request Time|Export status|Feature Name|"
            "Feature Description|Enforcement type|License type|Day-0 Verification",
        )
        if "entitlement_tag" not in fields:
            raise ValueError(f"Missing entitlement: {lines.next_line}")
        entry = cast(Usage, fields)
        if lines.take("Measurements:"):
            lines.expect("ENTITLEMENT:")
            interval = lines.expect(r"Interval: (\S+)")
            measurement = Measurement(interval=interval[1])
            if (value := lines.number(r"Current Value: (.+)")) is not None:
                measurement["current_value"] = value
            if reports := lines.take(rf"Current Report: {NUMBER}\s+Previous: {NUMBER}"):
                cast(dict, measurement).update(
                    number_fields(reports, "current_report", "previous")
                )
            entry["entitlement"] = measurement
        if soft := lines.take("Soft Enforced: (True|False)"):
            entry["soft_enforced"] = soft[1] == "True"
        add(usage, handle[1], entry, handle[0])
    return usage


def _product(lines: Lines, result: ShowLicenseTechSupportResult) -> None:
    row = lines.expect(r"UDI: PID:([^,]+),SN:(\S+)")
    product = Product(device=Device(pid=row[1], serial=row[2]))
    if lines.take("HA UDI List:"):
        product["ha_udi"] = _members(lines)
    result["product_information"] = product
    _heading(lines, "Agent Version")
    result["agent_version"] = lines.expect("Smart Agent for Licensing: (.+)")[1]
    _heading(lines, "Upcoming Scheduled Jobs")
    result["current_time"] = lines.expect("Current time: (.+)")[1]
    jobs: dict[str, str] = {}
    while row := lines.take(r"([^:]+): (.+)"):
        add(jobs, row[1], row[2], row[0])
    result["upcoming_scheduled_jobs"] = jobs


def _communication(lines: Lines, result: ShowLicenseTechSupportResult) -> None:
    result["communication_level_allowed"] = lines.expect(
        "Communication Level Allowed: (.+)"
    )[1]
    if state := lines.take("Overall State: (.+)"):
        if _present(state[1]):
            result["overall_state"] = state[1]
    stats: dict[str, Communication] = {}
    while operation := lines.take(r"([^:]+):"):
        row = lines.expect(
            rf"Attempts: Total={NUMBER}, Success={NUMBER}, Fail={NUMBER}\s+"
            rf"Ongoing Failure: Overall={NUMBER} Communication={NUMBER}"
        )
        entry = cast(
            Communication,
            number_fields(
                row,
                "total",
                "success",
                "fail",
                "ongoing_failure_overall",
                "ongoing_failure_communication",
            ),
        )
        details = _fields(
            lines, "Last Response|Failure Reason|Last Success Time|Last Failure Time"
        )
        cast(dict[str, object], entry).update(details)
        add(stats, operation[1], entry, operation[0])
    result["communication_statistics"] = stats


def _enforcement(lines: Lines, result: ShowLicenseTechSupportResult) -> None:
    result["enforcement_generated_on"] = lines.expect("Date: Generated on (.+)")[1]
    counts: dict[str, Enforcement] = {}
    while header := lines.take(r"(\S+) \((.+)\):"):
        reported = lines.expect(rf"Reported In Use Count: {NUMBER} on (.+)")
        entry = Enforcement(description=header[2], reported_on=reported[2])
        if reported[1]:
            entry["reported_in_use_count"] = int(reported[1])
        for label in (
            "Total Authorized Count",
            "Total Out-Of-Compliance Count",
            "Subscription Expired",
            "Insufficient Count",
            "No license",
            "Unknown Reason",
        ):
            if (count := lines.number(label + ": (.+)")) is not None:
                cast(dict, entry)[_key(label)] = count
        add(counts, header[1], entry, header[0])
    result["enforcement_status"] = counts


def _reservation(lines: Lines, result: ShowLicenseTechSupportResult) -> None:
    result["license_reservation"] = lines.expect("License reservation: (.+)")[1]
    lines.take("Last Data Push: <none>")
    lines.take("Last File Export: <none>")
    lines.expect("Overall status:")
    result["overall_status"] = _members(lines)
    lines.expect("Specified license reservations:")
    result["specified_license_reservations"] = []
    if lines.take("Purchased Licenses:"):
        result["purchased_licenses"] = lines.expect(
            "No Purchase Information Available"
        )[0]
    if lines.take("Last Reporting Not Required:"):
        result["last_reporting_not_required"] = lines.expect("Entitlement Tag: (.+)")[1]
    if lines.take("Enforcement Status:"):
        _enforcement(lines, result)
    if lines.take("Device Enforcement State:"):
        lines.expect("NOT APPLICABLE")


def _summary(lines: Lines) -> UsageSummary:
    total = lines.expect(rf"Total: {NUMBER},\s+Purged: {NUMBER}\({NUMBER}\)")
    ack = lines.expect(
        rf"Total Acknowledged Received: {NUMBER},"
        rf"\s+Waiting for Ack: {NUMBER}\({NUMBER}\)"
    )
    available = lines.expect(
        rf"Available to Report: {NUMBER}\s+Collecting Data: {NUMBER}"
    )
    storage = lines.expect(
        rf"Maximum Display: {NUMBER}\s+In Storage: {NUMBER},"
        rf"\s+MIA: {NUMBER}\({NUMBER}\)"
    )
    return {
        **number_fields(total, "total", "purged", "purged_parenthetical"),
        **number_fields(
            ack,
            "total_acknowledged_received",
            "waiting_for_ack",
            "waiting_for_ack_parenthetical",
        ),
        **number_fields(available, "available_to_report", "collecting_data"),
        **number_fields(
            storage, "maximum_display", "in_storage", "mia", "mia_parenthetical"
        ),
        "report_module_status": lines.expect("Report Module Status: (.+)")[1],
    }


def _reports(lines: Lines, result: ShowLicenseTechSupportResult) -> None:
    if lines.take("Usage Report Summary:"):
        lines.expect("=+")
        result["usage_report_summary"] = _summary(lines)
    if lines.take("Telemetry Report Summary:"):
        lines.expect("=+")
        result["telemetry_report_summary"] = _fields(
            lines, "Device Telemetry|Total current telemetry reports"
        )
    if lines.take("Device Telemetry Report Summary:"):
        lines.expect("=+")
        result["device_telemetry_report_summary"] = _fields(
            lines, "Data Channel|Reports on disk"
        )
        _trust_codes(lines, result)
    if lines.take("Product Analytics Report Summary:"):
        lines.expect("=+")
        result["product_analytics_report_summary"] = _fields(
            lines,
            "Product Analytics|Not Available Reason|"
            "Total current Product Analytics reports",
        )


def _trust(value: str) -> Trust:
    if value == "No Trust Data":
        return Trust(status=value)
    row = re.fullmatch(
        r"P:([^,]+),S:(\S+), state\[(\S+)\], (.+?)(?:\s+TrustId:(\d+))?", value
    )
    if not row:
        raise ValueError(f"Invalid trust data: {value}")
    trust = Trust(pid=row[1], serial=row[2], status=row[4])
    if _present(row[3]):
        trust["state"] = int(row[3]) if row[3].isdecimal() else row[3]
    if row[5]:
        trust["trust_id"] = row[5]
    return trust


def _add_trust(
    result: ShowLicenseTechSupportResult, row: re.Match[str], trust: Trust
) -> None:
    # Active and standby supervisors can share one serial. The trust rows
    # do not identify their roles, so preserve their order without guessing.
    entries = result.setdefault("trust", {}).setdefault(row[2], [])
    roles = result["product_information"].get("ha_udi", {})
    if entries and len(entries) >= sum(row[2] in members for members in roles.values()):
        raise ValueError(f"Duplicate trust entry: {row[0]}")
    entries.append(trust)


def _parameter(
    lines: Lines, fields: dict[str, str | int | bool], seen: set[str]
) -> None:
    row = lines.expect(r"([^:]+?)\s*::?\s*(.*)")
    key, value = row.groups()
    if key in seen:
        raise ValueError(f"Repeated agent field: {row[0]}")
    seen.add(key)
    # The same size field can temporarily read CALCULATING.
    if key in {"Event log max size", "Event log current size"}:
        key = _key(key) + "_kb"
        if value.endswith(" KB"):
            value = value.removesuffix(" KB")
            if _present(value) and not value.isdecimal():
                raise ValueError(f"Invalid event log size: {row[0]}")
    if _present(value):
        add(fields, key, _scalar(value), row[0])


def _other(lines: Lines, result: ShowLicenseTechSupportResult) -> None:
    fields: dict[str, str | int | bool] = {}
    seen: set[str] = set()
    while lines.rows and lines.next_line != "Platform Provided Mapping Table":
        if row := lines.take(r"P:([^,]+),S:([^:]+): (.+)"):
            trust = _trust(row[3])
            if (
                trust.get("pid", row[1]) != row[1]
                or trust.get("serial", row[2]) != row[2]
            ):
                raise ValueError(f"Inconsistent trust identity: {row[0]}")
            trust["pid"] = row[1]
            _add_trust(result, row, trust)
        elif row := lines.take(r"Local Device: (.+)"):
            if "local_device" in result:
                raise ValueError(f"Repeated local device: {row[0]}")
            result["local_device"] = _trust(row[1])
        else:
            _parameter(lines, fields, seen)
    result["other_info"] = fields


def _mapping(lines: Lines, result: ShowLicenseTechSupportResult) -> None:
    row = lines.expect(rf"(\S+): Total licenses found: {NUMBER}")
    result["platform_pid"] = row[1]
    if row[2]:
        result["total_licenses_found"] = int(row[2])
    lines.expect("Enforced Licenses:")
    products: dict[str, Mapping] = {}
    while lines.rows:
        header = lines.expect(r"P:([^,]+),S:(\S+):")
        product = Mapping(pid=header[1], licenses={})
        if not lines.take("No PD enforced licenses"):
            while feature := lines.take(r"([^:]+):\s+(.*?\(\d+\))"):
                tags = product["licenses"].setdefault(feature[1], [])
                if feature[2] in tags:
                    raise ValueError(f"Repeated enforced license: {feature[0]}")
                tags.append(feature[2])
            if not product["licenses"]:
                raise ValueError(f"Invalid enforced license: {lines.next_line}")
        add(products, header[2], product, header[0])
    result["enforced_licenses"] = products


def _heading(lines: Lines, title: str) -> None:
    lines.expect(re.escape(title))
    lines.expect("=+")


def _details(lines: Lines, result: ShowLicenseTechSupportResult) -> None:
    _heading(lines, "License Certificates")
    result["production_cert"] = (
        lines.expect("Production Cert: (True|False)")[1] == "True"
    )
    result["certificate_status"] = lines.expect(
        r"Not registered\. No certificates installed"
    )[0]
    _heading(lines, "HA Info")
    result["ha_info"] = _fields(
        lines, "RP Role|Chassis Role|Behavior Role|RMF|CF|CF State|Message Flow Allowed"
    )
    _heading(lines, "Reservation Info")
    _reservation(lines, result)
    _reports(lines, result)
    _heading(lines, "Other Info")
    _other(lines, result)
    _heading(lines, "Platform Provided Mapping Table")
    _mapping(lines, result)


@register(OS.CISCO_IOSXE, "show license tech support")
class ShowLicenseTechSupportParser(
    BaseParser[ShowLicenseTechSupportResult, "ShowLicenseTechSupportResultWithNulls"]
):
    """Parse show license tech support on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseTechSupportResult:
        """Read each section of the Smart Licensing diagnostic report."""
        lines = Lines(output, cls.command)
        result = cast(ShowLicenseTechSupportResult, timed_header(lines))
        if time := lines.take("No time source, (.+)"):
            add(cast(dict, result), "time", time[1], time[0])
        lines.take("Smart Licensing Tech Support info")
        _heading(lines, "Smart Licensing Status")
        _status(lines, result)
        _heading(lines, "License Usage")
        result["license_usage"] = _usage(lines)
        _heading(lines, "Product Information")
        _product(lines, result)
        _heading(lines, "Communication Statistics:")
        _communication(lines, result)
        _details(lines, result)
        return result
