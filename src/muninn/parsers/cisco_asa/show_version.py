"""Parse Cisco ASA ``show version``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import is_placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_version import ShowVersionResultWithNulls


class Port(TypedDict):
    """An internal or external port, including unused IRQ assignments."""

    type: str
    interface: NotRequired[str]
    mac_address: NotRequired[str]
    irq: NotRequired[int]


class Feature(TypedDict):
    """Licensed quantity or state with optional term."""

    value: NotRequired[int | str]
    term: NotRequired[str]


FeatureName = Annotated[str, SchemaDoc("Licensed feature name.")]
Scope = Annotated[
    str, SchemaDoc("Platform or user context, local or failover cluster.")
]
ActivationKey = Annotated[str, SchemaDoc("Active time-based activation key.")]


class Flash(TypedDict):
    """Storage in a numbered slot."""

    type: str
    size_mb: int


class ShowVersionResult(TypedDict):
    """Software, hardware, licensing, and configuration information."""

    version: str
    context: NotRequired[str]
    ssp_version: NotRequired[str]
    fxos_version: NotRequired[str]
    device_manager_version: NotRequired[str]
    compiled_on: str
    compiled_by: str
    system_image: NotRequired[str]
    config_file: NotRequired[str]
    hostname: str
    uptime: str
    failover_cluster_uptime: NotRequired[str]
    ssp_slot_number: NotRequired[str]
    model: str
    model_id: NotRequired[str]
    ram_mb: NotRequired[int]
    cpu: NotRequired[str]
    cpu_mhz: NotRequired[int]
    cpus: NotRequired[int]
    cores: NotRequired[int]
    asa_ram_mb: NotRequired[int]
    asa_cpus: NotRequired[int]
    asa_cores: NotRequired[int]
    internal_ata_compact_flash_mb: NotRequired[int]
    slots: NotRequired[dict[Annotated[str, SchemaDoc("Flash slot number.")], Flash]]
    bios_flash: NotRequired[str]
    bios_address: NotRequired[str]
    bios_flash_kb: NotRequired[int]
    encryption_hardware: NotRequired[str]
    encryption_revision: NotRequired[str]
    boot_microcode: NotRequired[str]
    ssl_ike_microcode: NotRequired[str]
    ipsec_microcode: NotRequired[str]
    accelerators: NotRequired[int]
    bmc_revision: NotRequired[str]
    bmc_firmware_version: NotRequired[str]
    interfaces: NotRequired[dict[Annotated[str, SchemaDoc("Interface number.")], Port]]
    license_mode: NotRequired[str]
    platform_license_state: NotRequired[str]
    entitlement_notice: NotRequired[str]
    memory_notice: NotRequired[str]
    activation_key_notice: NotRequired[str]
    licensed_features: NotRequired[dict[Scope, dict[FeatureName, Feature]]]
    license: NotRequired[str]
    flash_key_status: NotRequired[str]
    active_timebased_keys: NotRequired[dict[ActivationKey, dict[FeatureName, Feature]]]
    serial_number: NotRequired[str]
    running_permanent_activation_key: NotRequired[str]
    running_timebased_activation_key: NotRequired[str]
    configuration_register: NotRequired[str]
    image_type: NotRequired[str]
    key_version: NotRequired[str]
    configuration_last_modified_by: NotRequired[str]
    configuration_last_modified_at: NotRequired[str]


_PATTERNS = (
    r"Cisco Adaptive Security Appliance Software "
    r"Version (?P<version>\S+)(?: (?P<context>\S+))?",
    r"SSP Operating System Version (?P<ssp_version>\S+)",
    r"Firepower Extensible Operating System Version (?P<fxos_version>\S+)",
    r"Device Manager Version (?P<device_manager_version>\S+)",
    r"Compiled on (?P<compiled_on>.+) by (?P<compiled_by>.+)",
    r'System image file is "(?P<system_image>.+)"',
    r'Config file at boot was "(?P<config_file>.+)"',
    r"(?P<hostname>\S+) up (?P<uptime>.+)",
    r"failover cluster up (?P<failover_cluster_uptime>.+)",
    r"SSP Slot Number: (?P<ssp_slot_number>\S+)",
    r"Hardware:\s+(?P<model>[^,]+)(?:, (?P<ram_mb>\d+) MB RAM, CPU (?P<cpu>.+) "
    r"(?P<cpu_mhz>\d+) MHz,?(?: (?P<cpus>\d+) CPUs? \((?P<cores>\d+) cores\))?)?",
    r"ASA: (?P<asa_ram_mb>\d+) MB RAM, (?P<asa_cpus>\d+) "
    r"CPUs? \((?P<asa_cores>\d+) cores\)",
    r"Model Id:\s+(?P<model_id>\S+)",
    r"Internal ATA Compact Flash, (?P<internal_ata_compact_flash_mb>\d+)MB",
    r"BIOS Flash (?P<bios_flash>.+) @ (?P<bios_address>\S+), (?P<bios_flash_kb>\d+)KB",
    r"Encryption hardware device\s*: (?P<encryption_hardware>.+) "
    r"\(revision (?P<encryption_revision>\S+)\)",
    r"Boot microcode\s*: (?P<boot_microcode>\S+)",
    r"SSL/IKE microcode\s*: (?P<ssl_ike_microcode>\S+)",
    r"IP[sS]ec microcode\s*: (?P<ipsec_microcode>\S+)",
    r"Number of accelerators: (?P<accelerators>\d+)",
    r"Baseboard Management Controller \(revision (?P<bmc_revision>\S+)\) "
    r"Firmware Version: (?P<bmc_firmware_version>\S+)",
    r"License mode: (?P<license_mode>.+)",
    r"ASAv Platform License State: (?P<platform_license_state>.+)",
    r"(?P<entitlement_notice>No active entitlement: .+)",
    r"(?P<memory_notice>\*Memory resource allocation .+)",
    r"The Running Activation Key feature: (?P<activation_key_notice>.+)",
    r"This platform has an? (?P<license>.+) license\.",
    r"The flash permanent activation key is (?P<flash_key_status>.+)",
    r"Serial Number: (?P<serial_number>\S+)",
    r"Running Permanent Activation Key: (?P<running_permanent_activation_key>.+)",
    r"Running Timebased Activation Key: (?P<running_timebased_activation_key>.+)",
    r"Configuration register is (?P<configuration_register>\S+)",
    r"Image type\s*: (?P<image_type>\S+)",
    r"Key [vV]ersion\s*: (?P<key_version>\S+)",
    r"Configuration last modified by (?P<configuration_last_modified_by>\S+) "
    r"at (?P<configuration_last_modified_at>.+)",
)
_FIELDS = tuple(map(re.compile, _PATTERNS))
_NUMBERS = {
    "ram_mb",
    "cpu_mhz",
    "cpus",
    "cores",
    "asa_ram_mb",
    "asa_cpus",
    "asa_cores",
    "internal_ata_compact_flash_mb",
    "bios_flash_kb",
    "accelerators",
}
_PORT = re.compile(rf"(\d+): (\S+): (.+?)\s*:\s+(?:address is (\S+), )?irq ({NUMBER})")


def _field(result: dict, line: str) -> bool:
    for pattern in _FIELDS:
        if match := pattern.fullmatch(line):
            for key, value in match.groupdict().items():
                if key in result:
                    raise ValueError(f"Repeated field: {line}")
                if value and not is_placeholder(value):
                    result[key] = int(value) if key in _NUMBERS else value
            return True
    return False


def _hardware(result: dict, line: str) -> bool:
    if m := _PORT.fullmatch(line):
        ports = result.setdefault("interfaces", {})
        if m[1] in ports:
            raise ValueError(f"Repeated port: {line}")
        port = ports[m[1]] = Port(type=m[2])
        if not is_unset(m[5]):
            port["irq"] = int(m[5])
        if m[3] != "Not used":
            port["interface"] = canonical_interface_name(m[3], os=OS.CISCO_ASA)
        if m[4]:
            port["mac_address"] = m[4]
        return True
    if m := re.fullmatch(r"Slot (\d+): (.+), (\d+)MB", line):
        slots = result.setdefault("slots", {})
        if m[1] in slots:
            raise ValueError(f"Repeated slot: {line}")
        slots[m[1]] = Flash(type=m[2], size_mb=int(m[3]))
        return True
    return False


def _feature(features: dict[str, Feature], line: str) -> None:
    m = re.fullmatch(r"(.+?)\s*:\s+(\S+)(?:\s+(.+))?", line)
    if not m or m[1] in features:
        raise ValueError(f"Invalid licensed feature: {line}")
    feature = Feature()
    if not is_unset(m[2]):
        feature["value"] = int(m[2]) if m[2].isdecimal() else m[2]
    if m[3] and not is_unset(m[3]):
        feature["term"] = m[3]
    features[m[1]] = feature


def _section(sections: dict, name: str) -> dict[str, Feature]:
    if name in sections:
        raise ValueError(f"Repeated license section: {name}")
    features: dict[str, Feature] = {}
    sections[name] = features
    return features


@register(OS.CISCO_ASA, "show version")
class ShowVersionParser(BaseParser[ShowVersionResult, "ShowVersionResultWithNulls"]):
    """Parser for Cisco ASA ``show version``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INVENTORY})

    @classmethod
    def parse(cls, output: str) -> ShowVersionResult:
        """Parse ``show version`` CLI output."""
        result: dict = {}
        features = None
        for line in cli_lines(output):
            if _field(result, line) or _hardware(result, line):
                features = None
            elif re.fullmatch(
                r"(?:Failover cluster )?[Ll]icensed "
                r"features for this (?:platform|user context):",
                line,
            ):
                features = _section(
                    result.setdefault("licensed_features", {}), line[:-1]
                )
            elif line == "Active Timebased Activation Key:":
                if "active_timebased_keys" in result:
                    raise ValueError(f"Repeated heading: {line}")
                result["active_timebased_keys"] = {}
                features = None
            elif line.startswith("0x") and "active_timebased_keys" in result:
                features = _section(result["active_timebased_keys"], line)
            elif features is not None:
                _feature(features, line)
            else:
                raise ValueError(f"Invalid version row: {line}")
        if missing := ShowVersionResult.__required_keys__ - result.keys():
            raise ValueError(f"Missing version fields: {sorted(missing)}")
        return cast(ShowVersionResult, result)
