"""Parse IOS-XR show event manager policy registered output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    check_new,
    placeholder,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._system_tables import columns, integers
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_event_manager_policy_registered import (
        ShowEventManagerPolicyRegisteredResultWithNulls,
    )


PolicyType = Annotated[str, SchemaDoc("Event manager policy type.")]
PolicyName = Annotated[str, SchemaDoc("Policy filename.")]


class RegisteredPolicy(TypedDict):
    """Registration and event parameters for a policy."""

    number: NotRequired[int]
    policy_class: NotRequired[str]
    event_type: NotRequired[str]
    trap: NotRequired[str]
    time_registered: NotRequired[str]
    pattern: NotRequired[str]
    timer_name: NotRequired[str]
    time: NotRequired[float]
    cron_entry: NotRequired[str]
    nice: NotRequired[int]
    queue_priority: NotRequired[str]
    maxrun: NotRequired[float]
    scheduler: NotRequired[str]
    secu: NotRequired[str]
    persist_time_seconds: NotRequired[int]
    username: NotRequired[str]


class ShowEventManagerPolicyRegisteredResult(TypedDict):
    """Registered policies by type and filename."""

    policies: dict[PolicyType, dict[PolicyName, RegisteredPolicy]]


def _details(lines: Lines, policy: RegisteredPolicy) -> None:
    if pattern := lines.take(r"pattern \{(.+)\}"):
        policy["pattern"] = pattern[1]
    elif timer := lines.take(
        r"name \{(.+?)\} (?:time (\d+(?:\.\d+)?|--?|N/A)|cron entry \{(.+)\})"
    ):
        policy["timer_name"] = timer[1]
        if timer[3]:
            policy["cron_entry"] = timer[3]
        elif not placeholder(timer[2]):
            policy["time"] = float(timer[2])
    if options := lines.take(
        r"nice (-?\d+|--?|N/A) queue-priority (\S+) maxrun (\d+(?:\.\d+)?|--?|N/A)"
        r" scheduler (\S+) Secu (\S+)"
    ):
        _options(policy, *options.groups())
    if persist := lines.take(r"persist_time:\s+(\S+) seconds,\s+username:\s+(\S+)"):
        cast(dict[str, object], policy).update(
            integers(persist[0], persist_time_seconds=persist[1])
        )
        if not placeholder(persist[2]):
            policy["username"] = persist[2]


def _options(
    policy: RegisteredPolicy,
    nice: str,
    priority: str,
    maxrun: str,
    scheduler: str,
    secu: str,
) -> None:
    if not placeholder(nice):
        policy["nice"] = int(nice)
    if not placeholder(priority):
        policy["queue_priority"] = priority
    if not placeholder(maxrun):
        policy["maxrun"] = float(maxrun)
    if not placeholder(scheduler):
        policy["scheduler"] = scheduler
    if not placeholder(secu):
        policy["secu"] = secu


@register(
    OS.CISCO_IOSXR,
    r"show event manager policy registered(?: (?P<policy_type>[^\s|]+))?",
    doc_template="show event manager policy registered [<policy-type>]",
)
class ShowEventManagerPolicyRegisteredParser(
    BaseParser[
        ShowEventManagerPolicyRegisteredResult,
        "ShowEventManagerPolicyRegisteredResultWithNulls",
    ]
):
    """Parse show event manager policy registered on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowEventManagerPolicyRegisteredResult:
        """Return event manager policy registered data from the CLI output."""
        lines = Lines(without_prompt(output))
        header = lines.take(
            r"No\.\s+Class\s+Type\s+Event Type\s+Trap\s+Time Registered\s+Name"
        )
        policies: dict[str, dict[str, RegisteredPolicy]] = {}
        while lines.line:
            row = lines.require(
                r"(\S+)\s+(\S+)\s+(\S+)\s+(.+?)(?:\s{2,}(\S+))?\s+"
                r"(\w+ \w+\s+\d+ [\d:]+ \d{4}|(?i:--?|n/a|none|unknown))\s+(\S+)"
            )
            files = policies.setdefault(row[3], {})
            check_new(files, row[7], row[0])
            policy = cast(RegisteredPolicy, integers(row[0], number=row[1]))
            if not placeholder(row[6]):
                policy["time_registered"] = row[6]
            if not placeholder(row[2]):
                policy["policy_class"] = row[2]
            event, trap = row[4], row[5]
            if header and row.start(6) == header[0].index("Time"):
                event, trap = columns(
                    row[0][row.end(3) : row.start(6)],
                    header[0].index("Trap") - row.end(3),
                )
            if event and not placeholder(event):
                policy["event_type"] = event
            if trap and not placeholder(trap):
                policy["trap"] = trap
            _details(lines, policy)
            files[row[7]] = policy
        if not policies:
            raise ValueError("No registered policies")
        return {"policies": policies}
