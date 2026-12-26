"""Read IOS-XE subscriber session details, policy execution, and feature tables."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._bng import columns
from ._cli import NUMBER
from ._fields import CELL, add, is_placeholder
from ._l2vpn import match_columns
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_subscriber_session_detailed import (
        ShowSubscriberSessionDetailedResultWithNulls,
    )

SessionId = Annotated[str, SchemaDoc("Unique subscriber session ID.")]
ClassId = Annotated[str, SchemaDoc("Subscriber class ID.")]
RuleNumber = Annotated[str, SchemaDoc("Redirect rule number, including the # prefix.")]
SourceType = Annotated[str, SchemaDoc("Configuration source type.")]
SourceName = Annotated[str, SchemaDoc("Service, user, or interface name.")]
AttributeName = Annotated[str, SchemaDoc("Profile attribute name.")]
AttributeIndex = Annotated[str, SchemaDoc("Number printed after the attribute name.")]
Profile = dict[AttributeName, dict[AttributeIndex, list[str]]]


class ConfigEvent(TypedDict):
    """One session configuration change, most recent first."""

    access_type: str
    client: str
    policy_event: NotRequired[str]
    profile_name: NotRequired[str]
    references: NotRequired[int]
    attributes: NotRequired[Profile]


class Execution(TypedDict):
    """A rule or condition evaluation. Identical executions can recur."""

    condition_map: NotRequired[str]
    match_type: NotRequired[str]
    match: NotRequired[str]
    result: NotRequired[str]
    rule_map: NotRequired[str]
    condition: NotRequired[str]
    event: NotRequired[str]
    actions: NotRequired[dict[SequenceNumber, str]]


class SubscriberPolicy(TypedDict, total=False):
    """Session handles, downloaded profiles, and execution history."""

    context: str
    handle: str
    aaa_id: str
    flow_handle: str
    authentication_status: str
    profile_excluding_services: Profile
    profile_including_services: Profile
    config_history: list[ConfigEvent]
    active_services: list[str]
    executions: list[Execution]


class Classifier(TypedDict, total=False):
    """Directional traffic classifier."""

    direction: str
    packets: int
    bytes: int
    priority: int
    definition: str


class Policer(TypedDict, total=False):
    """Per-class policing parameters."""

    direction: str
    avg_rate: int
    normal_burst: int
    excess_burst: int
    source: str


class ConfigSource(TypedDict, total=False):
    """Time and AAA service identifier for a configuration source."""

    active_time: str
    aaa_service_id: str


class StaticRoute(TypedDict, total=False):
    """Static route configuration status."""

    configuration_status: str
    source: str


class TimeMonitor(TypedDict, total=False):
    """Prepaid time allocation and consumption."""

    direction: str
    threshold: int
    quota: int
    session_time: int
    source: str


class Accounting(TypedDict, total=False):
    """Per-class packet and byte counts."""

    direction: str
    packets: int
    bytes: int
    source: str


class VolumeMonitor(Accounting, total=False):
    """Prepaid volume counters and tariff settings."""

    usage_since_last_update: int
    total: int
    threshold: int
    quota: int
    post_tariff_threshold: int
    post_tariff_quota: int
    current_states: str


class Keepalive(TypedDict, total=False):
    """Keepalive settings for one class."""

    idle_period: int
    attempts: int
    interval: int
    protocol: str
    source: str


class AccessList(TypedDict, total=False):
    """Per-user ACL assignment."""

    direction: str
    protocol: str
    acl_name: str
    source: str


class Redirect(TypedDict, total=False):
    """One L4 redirect rule."""

    cfg: str
    definition: str
    source: str


class QosPolicy(TypedDict, total=False):
    """QoS policy on a subscriber class."""

    direction: str
    policy_name: str
    source: str


class Features(TypedDict, total=False):
    """Feature tables indexed by class ID."""

    static_routes: dict[ClassId, StaticRoute]
    prepaid_time_monitor: dict[ClassId, TimeMonitor]
    prepaid_volume_monitor: dict[ClassId, VolumeMonitor]
    keepalive: dict[ClassId, Keepalive]
    per_user_acl: dict[ClassId, AccessList]
    l4_redirect: dict[ClassId, dict[RuleNumber, Redirect]]
    qos_policy_map: dict[ClassId, QosPolicy]
    accounting: dict[ClassId, Accounting]


class SubscriberSession(TypedDict):
    """One subscriber session, including only the reported sections."""

    type: NotRequired[str]
    state: NotRequired[str]
    identity: NotRequired[str]
    ipv4_address: NotRequired[str]
    ipv6_address: NotRequired[str]
    uptime: NotRequired[str]
    last_changed: NotRequired[str]
    interface: NotRequired[str]
    switch_id: NotRequired[str]
    policy: NotRequired[SubscriberPolicy]
    classifiers: NotRequired[dict[ClassId, Classifier]]
    policing: NotRequired[dict[ClassId, Policer]]
    template_id: NotRequired[str]
    features: NotRequired[Features]
    configuration_sources: NotRequired[dict[SourceType, dict[SourceName, ConfigSource]]]


class ShowSubscriberSessionDetailedResult(TypedDict):
    """Subscriber details by UID, with the total when printed."""

    total_sessions: NotRequired[int]
    sessions: dict[SessionId, SubscriberSession]


def _profile(lines: Lines) -> Profile:
    profile: Profile = {}
    while row := lines.take(r"([\w-]+)\s+(\d+)\s+(.+)"):
        if row[3] != "<hidden>" and not is_placeholder(row[3]):
            profile.setdefault(row[1], {}).setdefault(row[2], []).append(row[3])
    return profile


def _history(lines: Lines) -> list[ConfigEvent]:
    history: list[ConfigEvent] = []
    while row := lines.take(r"Access-type: (.+) Client: (.+)"):
        entry = ConfigEvent(access_type=row[1], client=row[2])
        if event := lines.value(r"Policy event: (.+)"):
            entry["policy_event"] = event
        if profile := lines.take(
            rf"Profile name: (?P<profile_name>.+), (?P<references>{NUMBER}) references"
        ):
            entry.update(cast(ConfigEvent, columns(profile, numbers=("references",))))
            if attributes := _profile(lines):
                entry["attributes"] = attributes
        history.append(entry)
    return history


def _executions(lines: Lines) -> list[Execution]:
    executions: list[Execution] = []
    while lines.next_line.startswith("subscriber "):
        if condition := lines.take(r"subscriber condition-map (\S+) (\S+)"):
            match = lines.expect(r"match (.+) \[(\S+)\]")
            executions.append(
                Execution(
                    condition_map=condition[2],
                    match_type=condition[1],
                    match=match[1],
                    result=match[2],
                )
            )
        else:
            rule = lines.expect(r"subscriber rule-map (\S+)")
            event = lines.expect(r"condition (.+) event (.+)")
            actions: dict[str, str] = {}
            while row := lines.take(r"(\d+)\s+(.+)"):
                add(actions, row[1], row[2], row[0])
            execution = Execution(rule_map=rule[1], condition=event[1], event=event[2])
            if actions:
                execution["actions"] = actions
            executions.append(execution)
    return executions


def _policy(lines: Lines) -> SubscriberPolicy:
    policy = SubscriberPolicy()
    if context := lines.take(r"Context (?P<context>.+): Handle (?P<handle>.+)"):
        policy.update(cast(SubscriberPolicy, columns(context)))
    if aaa := lines.take(r"AAA_id (?P<aaa_id>.+): Flow_handle (?P<flow_handle>.+)"):
        policy.update(cast(SubscriberPolicy, columns(aaa)))
    if status := lines.value(r"Authentication status: (.+)"):
        policy["authentication_status"] = status
    if lines.take("Downloaded User profile, excluding services:"):
        policy["profile_excluding_services"] = _profile(lines)
    if lines.take("Downloaded User profile, including services:"):
        policy["profile_including_services"] = _profile(lines)
    if lines.take(r"Config history for session \(recent to oldest\):"):
        policy["config_history"] = _history(lines)
    if lines.take("Active services associated with session:"):
        services: list[str] = []
        while service := lines.take(r'name "(.+)"'):
            services.append(service[1])
        policy["active_services"] = services
    if lines.take("Rules, actions and conditions executed:"):
        policy["executions"] = _executions(lines)
    return policy


_DIRECTION = rf"(?P<direction>{CELL})\s+"
_SOURCE = rf"\s+(?P<source>{CELL})"
_TRAFFIC = _DIRECTION + rf"(?P<packets>{NUMBER})\s+(?P<bytes>{NUMBER})"
_TRAFFIC_FIELDS = ("packets", "bytes")


def _volume_details(lines: Lines, entry: dict[str, str | int]) -> None:
    for pattern in (
        rf"Usage\(since last update\): (?P<usage_since_last_update>{NUMBER}) "
        rf"- Total: (?P<total>{NUMBER})",
        rf"Threshold:(?P<threshold>{NUMBER}) - Quota:(?P<quota>{NUMBER})",
        rf"Post Tariff Threshold:(?P<post_tariff_threshold>{NUMBER}) "
        rf"- Quota:(?P<post_tariff_quota>{NUMBER})",
    ):
        if row := lines.take(pattern):
            entry.update(columns(row, numbers=tuple(row.groupdict())))
    if states := lines.value(r"Current states: (.+)"):
        entry["current_states"] = states


def _class_rows(lines: Lines, header: str, pattern: str) -> Iterator[re.Match[str]]:
    heading = lines.expect(r"Class-id\s+" + header)[0]
    labels = (
        r"Configuration Status|Session Time|ACL Name|Policy Name|Idle period|"
        r"Avg\. Rate|Normal Burst|Excess Burst|\S+"
    )
    starts = [token.start() for token in re.finditer(labels, heading)]
    if heading.endswith("Definition"):
        # Classifier definitions start one space before the column label.
        starts[-1] -= 1
    while re.match(r"\d", lines.next_line):
        line = lines.rows.popleft()
        # A free-form phrase before an empty Source can look like two cells.
        if heading.endswith("Source") and (
            "Configuration Status" in heading or "Definition" in heading
        ):
            boundary = starts[-1]
            if len(line) <= boundary:
                line += " -"
            elif not line[boundary - 1].isspace() and " " not in line[boundary:]:
                line = line[:boundary] + " " + line[boundary:]
        yield match_columns(re.compile(r"(\d+)\s+" + pattern), line, starts)


def _table(
    lines: Lines,
    header: str,
    pattern: str,
    numbers: tuple[str, ...] = (),
    *,
    volume: bool = False,
) -> dict[str, dict[str, str | int]]:
    entries: dict[str, dict[str, str | int]] = {}
    for row in _class_rows(lines, header, pattern):
        entry = columns(row, numbers=numbers)
        if volume:
            _volume_details(lines, entry)
        add(entries, row[1], entry, row[0])
    if not entries:
        raise ValueError(f"Missing class row: {lines.next_line}")
    return entries


def _redirects(lines: Lines) -> dict[str, dict[str, Redirect]]:
    entries: dict[str, dict[str, Redirect]] = {}
    pattern = rf"(#\d+)\s+(?P<cfg>{CELL})\s+(?P<definition>.+?)" + _SOURCE
    for row in _class_rows(lines, r"Rule\s+cfg\s+Definition\s+Source", pattern):
        add(
            entries.setdefault(row[1], {}), row[2], cast(Redirect, columns(row)), row[0]
        )
    if not entries:
        raise ValueError(f"Missing redirect rule: {lines.next_line}")
    return entries


# Heading, result field, column labels, row pattern and numeric fields.
_FEATURE_TABLES = {
    "Static Routes:": (
        "static_routes",
        r"Configuration Status\s+Source",
        r"(?P<configuration_status>.+?)" + _SOURCE,
        (),
    ),
    "Prepaid Time Monitor:": (
        "prepaid_time_monitor",
        r"Dir\s+Threshold\s+Quota\s+Session Time\s+Source",
        _DIRECTION + rf"(?P<threshold>{NUMBER})\s+(?P<quota>{NUMBER})\s+"
        rf"(?P<session_time>{NUMBER})" + _SOURCE,
        ("threshold", "quota", "session_time"),
    ),
    "Prepaid Volume Monitor:": (
        "prepaid_volume_monitor",
        r"Dir\s+Packets\s+Bytes\s+Source",
        _TRAFFIC + _SOURCE,
        _TRAFFIC_FIELDS,
    ),
    "Keepalive:": (
        "keepalive",
        r"Idle period\s+Attempts\s+Interval\s+Protocol\s+Source",
        rf"(?P<idle_period>{NUMBER})\s+(?P<attempts>{NUMBER})\s+"
        rf"(?P<interval>{NUMBER})\s+(?P<protocol>{CELL})" + _SOURCE,
        ("idle_period", "attempts", "interval"),
    ),
    "Per-User ACL:": (
        "per_user_acl",
        r"Dir\s+Protocol\s+ACL Name\s+Source",
        _DIRECTION + rf"(?P<protocol>{CELL})\s+(?P<acl_name>{CELL})" + _SOURCE,
        (),
    ),
    "QoS Policy Map:": (
        "qos_policy_map",
        r"Dir\s+Policy Name\s+Source",
        _DIRECTION + rf"(?P<policy_name>{CELL})" + _SOURCE,
        (),
    ),
    "Accounting:": (
        "accounting",
        r"Dir\s+Packets\s+Bytes\s+Source",
        _TRAFFIC + _SOURCE,
        _TRAFFIC_FIELDS,
    ),
}


def _features(lines: Lines) -> Features:
    features: dict[str, object] = {}
    while lines.next_line in _FEATURE_TABLES or lines.next_line == "L4 Redirect:":
        heading = lines.rows.popleft()
        if heading == "L4 Redirect:":
            add(features, "l4_redirect", _redirects(lines), heading)
        else:
            key, header, pattern, numbers = _FEATURE_TABLES[heading]
            table = _table(
                lines, header, pattern, numbers, volume=key == "prepaid_volume_monitor"
            )
            add(features, key, table, heading)
    return cast(Features, features)


def _sources(lines: Lines) -> dict[str, dict[str, ConfigSource]]:
    header = lines.expect(r"Type\s+Active Time\s+AAA Service ID\s+Name")[0]
    starts = [header.index(label) for label in ("Type", "Active Time", "AAA", "Name")]
    sources: dict[str, dict[str, ConfigSource]] = {}
    pattern = re.compile(
        rf"(\S+)\s+(?P<active_time>{CELL})\s+(?P<aaa_service_id>{NUMBER})\s+(\S+)"
    )
    while lines.rows and not lines.next_line.startswith(("Type:", "---")):
        line = lines.rows.popleft()
        row = match_columns(pattern, line, starts)
        if is_placeholder(row[4]):
            raise ValueError(f"Missing configuration source name: {line}")
        name = row[4]
        if row[1] == "INT":
            name = canonical_interface_name(name, os=OS.CISCO_IOSXE)
        add(
            sources.setdefault(row[1], {}),
            name,
            cast(ConfigSource, columns(row)),
            row[0],
        )
    if not sources:
        raise ValueError(f"Missing configuration source: {lines.next_line}")
    return sources


def _session_fields(lines: Lines, header: re.Match[str]) -> SubscriberSession:
    fields = columns(header)
    for pattern in (
        r"IPv4 Address: (?P<ipv4_address>.+)",
        r"IPv6 Address: (?P<ipv6_address>.+)",
        r"Session Up-time: (?P<uptime>.+), Last Changed: (?P<last_changed>.+)",
        r"Interface: (?P<interface>.+)",
        r"Switch-ID: (?P<switch_id>.+)",
    ):
        if row := lines.take(pattern):
            fields.update(columns(row, interfaces=("interface",)))
    return cast(SubscriberSession, fields)


def _session(lines: Lines, header: re.Match[str]) -> SubscriberSession:
    session = _session_fields(lines, header)
    if lines.take("Policy information:"):
        session["policy"] = _policy(lines)
    if lines.take("Classifiers:"):
        session["classifiers"] = cast(
            dict[str, Classifier],
            _table(
                lines,
                r"Dir\s+Packets\s+Bytes\s+Pri\.\s+Definition",
                _TRAFFIC + rf"\s+(?P<priority>{NUMBER})\s+(?P<definition>.+)",
                (*_TRAFFIC_FIELDS, "priority"),
            ),
        )
    if lines.take("Policing:"):
        session["policing"] = cast(
            dict[str, Policer],
            _table(
                lines,
                r"Dir\s+Avg\. Rate\s+Normal Burst\s+Excess Burst\s+Source",
                _DIRECTION + rf"(?P<avg_rate>{NUMBER})\s+(?P<normal_burst>{NUMBER})\s+"
                rf"(?P<excess_burst>{NUMBER})" + _SOURCE,
                ("avg_rate", "normal_burst", "excess_burst"),
            ),
        )
    if template := lines.value(r"Template Id\s*:\s*(.+)"):
        session["template_id"] = template
    if lines.take("Features:"):
        session["features"] = _features(lines)
    if lines.take("Configuration Sources:"):
        session["configuration_sources"] = _sources(lines)
    return session


@register(OS.CISCO_IOSXE, "show subscriber session detailed")
@register(OS.CISCO_IOSXE, "show subscriber session detail")
@register(OS.CISCO_IOSXE, "show subscriber session all")
@register(
    OS.CISCO_IOSXE,
    r"show subscriber session uid (?P<uid>\d+) detailed",
    doc_template="show subscriber session uid <uid> detailed",
)
@register(OS.CISCO_IOSXE, "show subscriber session feature l4redirect")
@register(
    OS.CISCO_IOSXE,
    r"show subscriber session uid (?P<uid>\d+) feature l4redirect",
    doc_template="show subscriber session uid <uid> feature l4redirect",
)
@register(OS.CISCO_IOSXE, "show subscriber session feature access-list")
@register(
    OS.CISCO_IOSXE,
    r"show subscriber session uid (?P<uid>\d+) feature access-list",
    doc_template="show subscriber session uid <uid> feature access-list",
)
class ShowSubscriberSessionDetailedParser(
    BaseParser[
        ShowSubscriberSessionDetailedResult,
        "ShowSubscriberSessionDetailedResultWithNulls",
    ]
):
    """Parse detailed subscriber reports and their feature-specific views."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM, ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowSubscriberSessionDetailedResult:
        """Read each UID with its own optional sections."""
        lines = Lines(
            output,
            r"show subscriber session (?:uid \d+ )?"
            r"(?:detail(?:ed)?|all|feature (?:l4redirect|access-list))",
        )
        result = ShowSubscriberSessionDetailedResult(sessions={})
        if (
            total := lines.number(
                r"Current Subscriber Information: Total sessions (.+)"
            )
        ) is not None:
            result["total_sessions"] = total
        while lines.rows:
            lines.take("-{3,}")
            header = lines.expect(
                r"Type: (?P<type>.+), UID: (\d+), State: (?P<state>.+), "
                r"Identity:\s*(?P<identity>.*)"
            )
            add(result["sessions"], header[2], _session(lines, header), header[0])
        if not result["sessions"] and result.get("total_sessions") != 0:
            raise ValueError("Missing subscriber session details")
        return result
