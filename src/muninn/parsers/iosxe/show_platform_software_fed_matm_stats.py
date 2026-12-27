"""Parse IOS-XE FED MATM counters."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import counters
from ._fed_l2 import MODE, MODE_DOC, SWITCH, SWITCH_DOC
from ._fed_punt import report

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_matm_stats import (
        ShowPlatformSoftwareFedMatmStatsResultWithNulls,
    )


class ShowPlatformSoftwareFedMatmStatsResult(TypedDict, total=False):
    """MAC table event and error counters."""

    total_non_cpu_mac_entries: int
    mac_learn_spi_msg_count: int
    mac_learn_spi_err_count: int
    mac_delete_spi_msg_count: int
    mac_delete_spi_err_count: int
    mac_learn_count: int
    mac_add_count: int
    mac_al_add_count: int
    mac_del_count: int
    mac_al_del_count: int
    mac_move_count: int
    mac_al_move_count: int
    mac_clear_count: int
    mac_del_all_count: int
    mac_table_create_count: int
    mac_vp_event_count: int
    mac_update_info_count: int
    mac_vlan_age_config_event_count: int
    mac_vlan_link_event_count: int
    mac_svi_linkevent_count: int
    mac_bsync_event_count: int
    mac_isync_event_count: int
    mac_recon_start_count: int
    mac_recon_event_count: int
    mac_ifm_event_count: int
    mac_fec_event_count: int
    mac_aging_tick_count: int
    mac_retry_event_count: int
    mac_hw_update_err_count: int
    mac_in_retryq_count: int
    mac_polling_timer_count: int
    mac_lisp_local_add_count: int
    mac_lisp_remote_add_count: int
    mac_lisp_local_move_count: int
    mac_lisp_remote_move_count: int
    mac_lisp_delete_count: int
    mac_vpls_move_from_to_count: int
    static_mac_learn_record_drop_count: int


@register(
    OS.CISCO_IOSXE, SWITCH + r"matm stats", doc_template=SWITCH_DOC + "matm stats"
)
@register(OS.CISCO_IOSXE, MODE + r"matm stats", doc_template=MODE_DOC + "matm stats")
class ShowPlatformSoftwareFedMatmStatsParser(
    BaseParser[
        ShowPlatformSoftwareFedMatmStatsResult,
        "ShowPlatformSoftwareFedMatmStatsResultWithNulls",
    ]
):
    """Parse FED MATM counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedMatmStatsResult:
        """Read MATM counters."""
        lines = report(output)
        lines.expect("MATM counters")
        return cast(
            ShowPlatformSoftwareFedMatmStatsResult,
            counters(lines.rows, ShowPlatformSoftwareFedMatmStatsResult),
        )
