"""Parse Fortinet FortiOS 'get system status' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import labeled_fields, populated
from muninn.parsers.fortinet_fortios._fortios_fields import (
    insert,
    lines,
    match_row,
    number,
    read_fields,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.get_system_status import (
        GetSystemStatusResultWithNulls,
    )

ComponentName = Annotated[str, SchemaDoc("Database, model or engine label.")]
Mode = Annotated[str, SchemaDoc("Virtual domain operation mode.")]


class Component(TypedDict):
    """Reported version and timestamp."""

    version: str
    timestamp: str


class VmResources(TypedDict, total=False):
    """VM use and license limits."""

    cpus: int
    allowed_cpus: int
    ram_mb: int
    allowed_ram_mb: int


class GetSystemStatusResult(TypedDict):
    """FortiGate identity, software, virtual domains and HA status."""

    model: str
    version: str
    build: str
    build_date: str
    release: str
    first_ga_patch_build_date: NotRequired[str]
    current_security_level: NotRequired[str]
    security_level: NotRequired[str]
    firmware_signature: NotRequired[str]
    components: NotRequired[dict[ComponentName, Component]]
    serial_number: NotRequired[str]
    license_status: NotRequired[str]
    evaluation_license_expires: NotRequired[str]
    vm_resources: NotRequired[VmResources]
    bios_version: NotRequired[str]
    system_part_number: NotRequired[str]
    log_hard_disk: NotRequired[str]
    hostname: NotRequired[str]
    private_encryption: NotRequired[str]
    operation_mode: NotRequired[str]
    current_virtual_domain: NotRequired[str]
    max_virtual_domains: NotRequired[int]
    virtual_domains: NotRequired[dict[Mode, int]]
    virtual_domain_configuration: NotRequired[str]
    fips_cc_mode: NotRequired[str]
    current_ha_mode: NotRequired[str]
    ha_role: NotRequired[str]
    cluster_uptime: NotRequired[str]
    cluster_state_change_time: NotRequired[str]
    branch_point: NotRequired[str]
    release_version_information: NotRequired[str]
    fortios_x86_64: NotRequired[bool]
    system_time: NotRequired[str]
    last_reboot_reason: NotRequired[str]


_LABELS = {
    "First GA patch build date",
    "Current Security Level",
    "Security Level",
    "Firmware Signature",
    "Serial-Number",
    "License Status",
    "Evaluation License Expires",
    "BIOS version",
    "System Part-Number",
    "Log hard disk",
    "Hostname",
    "Private Encryption",
    "Operation Mode",
    "Current virtual domain",
    "Virtual domain configuration",
    "FIPS-CC mode",
    "Cluster uptime",
    "Cluster state change time",
    "Branch point",
    "Release Version Information",
    "System time",
    "Last reboot reason",
}
_COMPONENTS = {
    "Virus-DB",
    "Extended DB",
    "Extreme DB",
    "AV AI/ML Model",
    "IPS-DB",
    "IPS-ETDB",
    "APP-DB",
    "INDUSTRIAL-DB",
    "IPS Malicious URL Database",
    "Botnet DB",
    "FMWP-DB",
    "IoT-Detect",
    "OT-Detect-DB",
    "OT-Patch-DB",
    "OT-Threat-DB",
    "IPS-Engine",
}
_SPECIAL = {
    "VM Resources",
    "Max number of virtual domains",
    "Virtual domains status",
    "Current HA mode",
    "FortiOS x86-64",
}
_VERSION = r"Version: (\S+) (\S+?),build([^,]+),(\S+) \((.+)\)"


def _detail(result: GetSystemStatusResult, label: str, value: str) -> None:
    row = f"{label}: {value}"
    if label in _COMPONENTS:
        version, timestamp = match_row(r"([^()]+)\((.+)\)", value).groups()
        result.setdefault("components", {})[label] = Component(
            version=version, timestamp=timestamp
        )
    elif label == "VM Resources":
        resources = VmResources()
        values = match_row(
            r"(\S+) CPU/(\S+) allowed, (\S+) MB RAM/(\S+) MB allowed", value
        )
        read_fields(
            cast(dict, resources),
            VmResources,
            ("cpus", "allowed_cpus", "ram_mb", "allowed_ram_mb"),
            values.groups(),
            row,
        )
        result["vm_resources"] = resources
    elif label == "Max number of virtual domains":
        result["max_virtual_domains"] = number(value, row)
    elif label == "Virtual domains status":
        for domain in value.split(", "):
            count, mode = match_row(r"(\d+) in (\S+) mode", domain).groups()
            insert(result.setdefault("virtual_domains", {}), mode, int(count), row)
    elif label == "Current HA mode":
        mode, _, role = value.partition(", ")
        result["current_ha_mode"] = mode
        if populated(role):
            result["ha_role"] = role
    elif label == "FortiOS x86-64":
        if value not in {"Yes", "No"}:
            raise ValueError(f"Invalid architecture flag: {row}")
        result["fortios_x86_64"] = value == "Yes"
    else:
        cast(dict, result)[re.sub("[- ]", "_", label.lower())] = value


@register(OS.FORTINET_FORTIOS, "get system status")
class GetSystemStatusParser(
    BaseParser[GetSystemStatusResult, "GetSystemStatusResultWithNulls"]
):
    """Parse 'get system status'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> GetSystemStatusResult:
        """Read the FortiOS release, component versions and system settings."""
        rows = lines(output)
        if not rows:
            raise ValueError("Missing FortiOS version")
        model, version, build, date, release = match_row(_VERSION, rows[0]).groups()
        result = GetSystemStatusResult(
            model=model, version=version, build=build, build_date=date, release=release
        )
        for label, value in labeled_fields(
            rows[1:], _LABELS | _COMPONENTS | _SPECIAL
        ).items():
            _detail(result, label, value)
        return result
