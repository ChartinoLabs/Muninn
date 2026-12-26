"""Parse IOS-XE 'show utd engine standard config' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, read_fields
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_utd_engine_standard_config import (
        ShowUtdEngineStandardConfigResultWithNulls,
    )


PolicyName = Annotated[str, SchemaDoc("UTD policy name.")]
ProfileName = Annotated[str, SchemaDoc("Threat inspection profile name.")]


class Policy(TypedDict, total=False):
    """Profile referenced by a UTD policy."""

    threat_profile: str


class ThreatProfile(TypedDict, total=False):
    """Inspection parameters of a threat profile."""

    mode: str
    policy: str
    logging_level: str


class ShowUtdEngineStandardConfigResult(TypedDict, total=False):
    """Engine settings, policy references, and profile tables."""

    unified_policy: str
    url_filtering_cloud_lookup: str
    url_filtering_on_box_lookup: str
    file_reputation_cloud_lookup: str
    file_analysis_cloud_submission: str
    tls_decryption_dataplane_policy: str
    normalizer: str
    flow_logging: str
    policies: dict[PolicyName, Policy]
    virtual_port_group_id: str
    threat_inspection_profiles: dict[ProfileName, ThreatProfile]
    threat_inspection_whitelist_profiles: list[str]
    web_filter_profiles: list[str]
    tls_decryption_profiles: list[str]
    file_analysis_profiles: list[str]
    file_reputation_profiles: list[str]


_SETTINGS = {
    "Unified Policy": "unified_policy",
    "URL-Filtering Cloud Lookup": "url_filtering_cloud_lookup",
    "URL-Filtering On-box Lookup": "url_filtering_on_box_lookup",
    "File-Reputation Cloud Lookup": "file_reputation_cloud_lookup",
    "File-Analysis Cloud Submission": "file_analysis_cloud_submission",
    "UTD TLS-Decryption Dataplane Policy": "tls_decryption_dataplane_policy",
    "Normalizer": "normalizer",
    "Flow Logging": "flow_logging",
}
_EMPTY_TABLES = {
    "threat-inspection whitelist profile": "threat_inspection_whitelist_profiles",
    "web-filter profile": "web_filter_profiles",
    "TLS-Decryption profile": "tls_decryption_profiles",
    "File analysis": "file_analysis_profiles",
    "File reputation": "file_reputation_profiles",
}


def _profiles(lines: Lines) -> dict[str, ThreatProfile]:
    profiles: dict[str, ThreatProfile] = {}
    while row := lines.take(r"Threat profile:\s*(\S+)"):
        fields = []
        while field := lines.take(r"(?:Mode|Policy|Logging level):.*"):
            fields.append(field[0])
        values = read_fields(
            fields,
            {"Mode": "mode", "Policy": "policy", "Logging level": "logging_level"},
            set(),
            strict=True,
        )
        add(profiles, row[1], cast(ThreatProfile, values), row[0])
    if not profiles:
        raise ValueError(f"Missing threat profile: {lines.next_line}")
    return profiles


def _tables(lines: Lines, result: ShowUtdEngineStandardConfigResult) -> None:
    if lines.take("UTD Policy table entries:"):
        policies: dict[str, Policy] = {}
        while row := lines.take(r"Policy:\s*(\S+)"):
            policy = Policy()
            if profile := lines.value(r"Threat Profile:\s*(.+)"):
                policy["threat_profile"] = profile
            add(policies, row[1], policy, row[0])
        if not policies:
            raise ValueError(f"Missing UTD policy: {lines.next_line}")
        result["policies"] = policies
    if value := lines.value(r"VirtualPortGroup Id:\s*(.+)"):
        result["virtual_port_group_id"] = value
    if lines.take("UTD threat-inspection profile table entries:"):
        result["threat_inspection_profiles"] = _profiles(lines)
    for label, key in _EMPTY_TABLES.items():
        if lines.take(f"UTD {label} table entries:?"):
            lines.expect(f"UTD {label.removesuffix(' profile')} profile table is empty")
            cast(dict[str, object], result)[key] = []


@register(OS.CISCO_IOSXE, "show utd engine standard config")
class ShowUtdEngineStandardConfigParser(
    BaseParser[
        ShowUtdEngineStandardConfigResult, "ShowUtdEngineStandardConfigResultWithNulls"
    ]
):
    """Parser for 'show utd engine standard config' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowUtdEngineStandardConfigResult:
        """Read enabled features and explicitly empty profile tables."""
        lines = Lines(output, "show utd engine standard config")
        lines.expect("UTD Engine Standard Configuration:")
        settings = []
        while lines.rows and lines.next_line.partition(":")[0] in _SETTINGS:
            settings.append(lines.rows.popleft())
        result = cast(
            ShowUtdEngineStandardConfigResult,
            read_fields(settings, _SETTINGS, set(), strict=True),
        )
        _tables(lines, result)
        lines.finish()
        if not result:
            raise ValueError("Missing UTD configuration")
        return result
