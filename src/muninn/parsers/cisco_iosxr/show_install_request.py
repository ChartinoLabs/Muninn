"""Parser for 'show install request' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_install_request import (
        ShowInstallRequestResultWithNulls,
    )


class LastOperationEntry(TypedDict):
    """Schema for the last install operation performed."""

    operation_id: int
    request: str
    state: str


class ShowInstallRequestResult(TypedDict):
    """Schema for 'show install request' parsed output on IOS-XR.

    Top-level keys:
        in_progress: Whether an install operation is currently in progress.
        last_operation: Details of the last operation performed, if present.
    """

    in_progress: NotRequired[bool]
    last_operation: NotRequired[LastOperationEntry]


@register(OS.CISCO_IOSXR, "show install request")
class ShowInstallRequestParser(
    BaseParser[ShowInstallRequestResult, "ShowInstallRequestResultWithNulls"]
):
    """Parser for 'show install request' command on Cisco IOS-XR.

    Parses the current install request status, including whether an
    operation is in progress and details of the last operation performed.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    _NO_OPERATION = re.compile(r"^No install operation in progress", re.IGNORECASE)
    _IN_PROGRESS = re.compile(
        r"^Install operation(?: \d+)?(?: is)? in progress\b", re.IGNORECASE
    )
    _OPERATION_ID = re.compile(r"^Operation Id\s*:\s*(?P<id>\d+)")
    _REQUEST = re.compile(r"^Request\s*:\s*(?P<request>.+\S)")
    _STATE = re.compile(r"^State\s*:\s*(?P<state>.+\S)")

    # Dispatch table: (pattern_attr, field_name, transform)
    _LINE_MATCHERS: ClassVar[list[tuple[str, str, type]]] = [
        ("_OPERATION_ID", "operation_id", int),
        ("_REQUEST", "request", str),
        ("_STATE", "state", str),
    ]

    @classmethod
    def parse(cls, output: str) -> ShowInstallRequestResult:
        """Parse 'show install request' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed install request status with operation details.
        """
        in_progress: bool | None = None
        fields: dict[str, str | int | None] = {
            "operation_id": None,
            "request": None,
            "state": None,
        }

        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            if cls._NO_OPERATION.match(stripped):
                in_progress = False
                continue

            if cls._IN_PROGRESS.match(stripped):
                in_progress = True
            cls._match_field(stripped, fields)

        return cls._build_result(in_progress, fields)

    @classmethod
    def _match_field(cls, stripped: str, fields: dict[str, str | int | None]) -> None:
        """Try each line matcher and store the first match into fields."""
        for attr, field_name, transform in cls._LINE_MATCHERS:
            pattern = getattr(cls, attr)
            match = pattern.match(stripped)
            if match:
                fields[field_name] = transform(match.group(1))
                return

    @classmethod
    def _build_result(
        cls, in_progress: bool | None, fields: dict[str, str | int | None]
    ) -> ShowInstallRequestResult:
        """Assemble the final result dict from parsed fields."""
        result: ShowInstallRequestResult = {}
        if in_progress is not None:
            result["in_progress"] = in_progress

        if all(fields[k] is not None for k in ("operation_id", "request", "state")):
            result["last_operation"] = LastOperationEntry(
                operation_id=cast(int, fields["operation_id"]),
                request=cast(str, fields["request"]),
                state=cast(str, fields["state"]),
            )

        return result
