"""Parse OneAccess OneOS 'show voice mos' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    blocks,
    insert,
    labeled,
    lines,
    require,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_voice_mos import ShowVoiceMosResultWithNulls

Period = Annotated[str, SchemaDoc("Call quality reporting period.")]


class Quality(TypedDict):
    """Hourly call quality."""

    calls: NotRequired[int]
    average_mos: NotRequired[float]
    minimum_mos: NotRequired[float]
    maximum_mos: NotRequired[float]
    average_erl: NotRequired[int]
    average_acom: NotRequired[int]
    average_loss_rate: NotRequired[int]
    average_jitter: NotRequired[int]
    average_max_delay: NotRequired[int]
    average_pdd: NotRequired[int]


class ShowVoiceMosResult(TypedDict):
    """Voice call quality by reporting period."""

    periods: dict[Period, Quality]


_LABELS = {
    "Number of Call": "calls",
    "Average of MOS": "average_mos",
    "Minimum MOS": "minimum_mos",
    "Maximum MOS": "maximum_mos",
    "Average of ERL": "average_erl",
    "Average of ACOM": "average_acom",
    "Average of loss-rate": "average_loss_rate",
    "Average of jitter": "average_jitter",
    "Average of Max delay": "average_max_delay",
    "Average Pdd": "average_pdd",
}


@register(OS.ONEACCESS_ONEOS, "show voice mos")
class ShowVoiceMosParser(BaseParser[ShowVoiceMosResult, "ShowVoiceMosResultWithNulls"]):
    """Parse 'show voice mos'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.QOS, ParserTag.CONNECTIVITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVoiceMosResult:
        """Read voice call quality by reporting period."""
        rows = lines(output, cls.command)
        require("-+ Call Quality -+", rows.pop(0))
        if rows:
            require("-+", rows.pop())
        result = ShowVoiceMosResult(periods={})
        convert = {k: float if k.endswith("_mos") else int for k in _LABELS.values()}
        for head, data in blocks(rows, r"-+ (.+) -+"):
            entry = labeled(data, _LABELS, convert)
            if not entry:
                raise ValueError(f"Missing quality data: {head[0]}")
            insert(result["periods"], head[1], cast(Quality, entry), head[0])
        return result
