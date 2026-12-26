"""Parse NX-OS DPLL state and reference clock measurements."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import fields, present
from muninn.parsers.nxos._tables import blocks, check_new
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_hardware_internal_tctrl_usd_dpll_state import (
        ShowHardwareInternalTctrlUsdDpllStateResultWithNulls,
    )


Instance = Annotated[str, SchemaDoc("Hardware instance number.")]
DpllId = Annotated[str, SchemaDoc("DPLL number.")]
ReferenceClock = Annotated[str, SchemaDoc("Reference clock name.")]


class Dpll(TypedDict, total=False):
    """DPLL monitor register, state, reference, and tuning settings."""

    monitor_register: str
    monitor_address: str
    monitor_value: str
    status: str
    lock: str
    ho: str
    ho_ready: str
    step_time_in_progress: str
    flhit: str
    pslhit: str
    mode: str
    mode_code: int
    ref_id: str
    ref_id_code: int
    nco_assist_pair_hw_lock_status: str
    nco_assist_pair_hw_lock_code: int
    psl: int
    bandwidth: int
    var_bw: int
    pull_in_range: int


class Clock(TypedDict):
    """Reference ID, measured frequency, and optional frequency error."""

    id: int
    measured_freq_hz: NotRequired[int]
    freq_err_ppm: NotRequired[float]


class ShowHardwareInternalTctrlUsdDpllStateResult(TypedDict):
    """Hardware state by instance and DPLL, followed by reference clocks."""

    instances: dict[Instance, dict[DpllId, Dpll]]
    reference_clocks: NotRequired[dict[ReferenceClock, Clock]]


_SECTION = r"-+ INST:(\d+) DPLL (\d+) -+|Refclk\s+Measured Freq\(Hz\)\s+Freq Err\(PPM\)"
_FIELDS = (
    r"lock:\s+(?P<lock>.+)",
    r"ho:\s+(?P<ho>.+)",
    r"ho_ready\s+(?P<ho_ready>.+)",
    r"step_time in progress\s+(?P<step_time_in_progress>.+)",
    r"flhit\s+(?P<flhit>.+)",
    r"pslhit\s+(?P<pslhit>.+)",
    r"NCO Assist Pair HW lock status: (?P<nco_assist_pair_hw_lock_status>.+)"
    r"\((?P<nco_assist_pair_hw_lock_code>-?\d+)\)",
    r"PSL\s+(?P<psl>\S+)\s+Bandwidth\s+(?P<bandwidth>\S+)"
    r"\s+Var BW\s+(?P<var_bw>\S+)\s+PullInRange\s+(?P<pull_in_range>\S+)",
)


def _dpll(number: str, body: list[str]) -> Dpll:
    patterns = (
        rf"(?P<monitor_register>dpll_mon_status_{number})"
        r" \((?P<monitor_address>\S+)\): "
        r"(?P<monitor_value>\S+): (?P<status>.+)",
        rf"dpll {number} mode (?P<mode>.+)\((?P<mode_code>-?\d+)\) "
        r"refId (?P<ref_id>\S+)\((?P<ref_id_code>-?\d+)\)",
        *_FIELDS,
    )
    entry = fields(
        body,
        patterns,
        mode_code=int,
        ref_id_code=int,
        nco_assist_pair_hw_lock_code=int,
        psl=int,
        bandwidth=int,
        var_bw=int,
        pull_in_range=int,
    )
    if not entry:
        raise ValueError(f"Missing DPLL {number} state")
    return cast(Dpll, entry)


def _clocks(rows: list[str]) -> dict[str, Clock]:
    clocks: dict[str, Clock] = {}
    for row in rows:
        if not (m := re.fullmatch(r"(\S+)\((\d+)\)\s*:\s+(\S+)(?:\s+(\S+))?", row)):
            raise ValueError(f"Invalid reference clock: {row}")
        clock = Clock(id=int(m[2]))
        if m[3] != "NA" and present(m[3]):
            if not m[3].isdecimal():
                raise ValueError(f"Invalid measured frequency: {row}")
            clock["measured_freq_hz"] = int(m[3])
        if m[4] != "NA" and present(m[4]):
            try:
                clock["freq_err_ppm"] = float(m[4])
            except ValueError as exc:
                raise ValueError(f"Invalid frequency error: {row}") from exc
        insert(clocks, m[1], clock, row)
    if not clocks:
        raise ValueError("Missing reference clocks")
    return clocks


@register(OS.CISCO_NXOS, "show hardware internal tctrl_usd dpll state")
class ShowHardwareInternalTctrlUsdDpllStateParser(
    BaseParser[
        ShowHardwareInternalTctrlUsdDpllStateResult,
        "ShowHardwareInternalTctrlUsdDpllStateResultWithNulls",
    ]
):
    """Parse DPLL state and reference clock measurements."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowHardwareInternalTctrlUsdDpllStateResult:
        """Parse the CLI output."""
        rows = lines(output, "show hardware internal tctrl_usd dpll state")
        first = next(rows, "")
        if not re.fullmatch(r"/=+DPLL HW State=+/", first):
            raise ValueError(f"Expected DPLL state heading: {first}")
        result: ShowHardwareInternalTctrlUsdDpllStateResult = {"instances": {}}
        for header, body in blocks(rows, _SECTION):
            if header[1]:
                instance = result["instances"].setdefault(header[1], {})
                insert(instance, header[2], _dpll(header[2], body), header[0])
            else:
                check_new(result, "reference_clocks", header[0])
                result["reference_clocks"] = _clocks(body)
        if not result["instances"]:
            raise ValueError("Missing DPLL state")
        return result
