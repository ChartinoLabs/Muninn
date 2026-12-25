"""Parse IOS-XE show aaa method-lists all output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_aaa_method_lists_authentication import (
    MethodListName,
    QueueName,
)
from muninn.parsers.iosxe._security import Lines, is_reported
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_aaa_method_lists import (
        ShowAaaMethodListsResultWithNulls,
    )


class MethodListEntry(TypedDict):
    """A configured or permanent method list."""

    valid: NotRequired[bool]
    id: NotRequired[str | int]
    state: NotRequired[str]
    methods: NotRequired[list[str]]
    method_chain: NotRequired[str]
    action: NotRequired[str]


class QueueEntry(TypedDict):
    """Authentication lists in one queue."""

    lists: dict[MethodListName, MethodListEntry]


class AuthenticationLists(TypedDict):
    """Authentication queues and method lists."""

    queues: dict[QueueName, QueueEntry]
    permanent_lists: NotRequired[dict[MethodListName, MethodListEntry]]


class AuthorizationLists(TypedDict):
    """Authorization queues and method lists."""

    author_queues: list[str]
    configured: NotRequired[dict[QueueName, dict[MethodListName, MethodListEntry]]]
    permanent_lists: NotRequired[dict[MethodListName, MethodListEntry]]


class AccountingLists(TypedDict):
    """Accounting queues and method lists."""

    acct_queues: list[str]
    configured: NotRequired[dict[QueueName, dict[MethodListName, MethodListEntry]]]
    permanent_lists: NotRequired[dict[MethodListName, MethodListEntry]]


class ShowAaaMethodListsResult(TypedDict):
    """Method lists grouped by the queue prefix in the combined output."""

    authen: NotRequired[AuthenticationLists]
    author: NotRequired[AuthorizationLists]
    acct: NotRequired[AccountingLists]


_ENTRY = (
    r"name=\s*(.+?)\s+valid=(\S+)\s+id=(\S+)\s+"
    r"(?:Action=(.+?)\s+)?:state=(\S+)\s*:\s*(.*)"
)


def _entry(row: re.Match[str]) -> MethodListEntry:
    _, valid, identifier, action, state, _ = row.groups()
    entry = MethodListEntry()
    if is_reported(valid):
        if valid.upper() not in {"TRUE", "FALSE"}:
            raise ValueError(f"Invalid method-list validity: {row[0]}")
        entry["valid"] = valid.upper() == "TRUE"
    if is_reported(identifier):
        if not re.fullmatch(r"[0-9a-fA-F]+", identifier):
            raise ValueError(f"Invalid method-list ID: {row[0]}")
        entry["id"] = int(identifier) if identifier.isdecimal() else identifier
    if is_reported(state):
        entry["state"] = state
    if action and is_reported(action):
        entry["action"] = action
    return entry


def _lists(lines: Lines, *, configured: bool = False) -> dict[str, MethodListEntry]:
    lists: dict[str, MethodListEntry] = {}
    while row := lines.take(_ENTRY):
        if row[1] in lists:
            raise ValueError(f"Duplicate method list: {row[0]}")
        entry = _entry(row)
        methods = row[6].split()
        if methods and methods[-1] == "SERVER_GROUP":
            methods.append(lines.expect(r"[^\s=]+")[0])
        if methods and not configured:
            entry["methods"] = methods
        if methods and (configured or "SERVER_GROUP" in methods):
            entry["method_chain"] = " ".join(methods)
        lists[row[1]] = entry
    return lists


def _queues(
    lines: Lines, prefix: str
) -> tuple[list[str], dict[str, dict[str, MethodListEntry]]]:
    # Repeated command queues have no printed privilege number.
    names: list[str] = []
    configured: dict[str, dict[str, MethodListEntry]] = {}
    while row := lines.take(rf"{prefix} queue=(\S+)"):
        names.append(row[1])
        for name, entry in _lists(lines, configured=True).items():
            lists = configured.setdefault(row[1], {})
            if name in lists:
                raise ValueError(f"Duplicate list {name} under {row[0]}")
            lists[name] = entry
    return names, configured


def _authentication(lines: Lines) -> dict[str, QueueEntry]:
    queues: dict[str, QueueEntry] = {}
    while row := lines.take(r"authen queue=(\S+)"):
        if row[1] in queues:
            raise ValueError(f"Duplicate authentication queue: {row[0]}")
        queues[row[1]] = QueueEntry(lists=_lists(lines))
    return queues


@register(OS.CISCO_IOSXE, "show aaa method-lists all")
class ShowAaaMethodListsParser(
    BaseParser[ShowAaaMethodListsResult, "ShowAaaMethodListsResultWithNulls"]
):
    """Parse show aaa method-lists all on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowAaaMethodListsResult:
        """Read each service's queues before its own permanent lists."""
        lines = Lines(output, cls.command)
        result = ShowAaaMethodListsResult()
        queues = _authentication(lines)
        if queues:
            result["authen"] = AuthenticationLists(queues=queues)
            if lines.take("permanent lists"):
                result["authen"]["permanent_lists"] = _lists(lines)
        names, configured = _queues(lines, "author")
        if names:
            result["author"] = AuthorizationLists(author_queues=names)
            if configured:
                result["author"]["configured"] = configured
            if lines.take("permanent lists"):
                result["author"]["permanent_lists"] = _lists(lines)
        names, configured = _queues(lines, "acct")
        if names:
            result["acct"] = AccountingLists(acct_queues=names)
            if configured:
                result["acct"]["configured"] = configured
            if lines.take("permanent lists"):
                result["acct"]["permanent_lists"] = _lists(lines)
        lines.finish()
        return result
