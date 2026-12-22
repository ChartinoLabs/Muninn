"""Regression tests for printed values and dynamic dictionary keys."""

import pytest

from muninn.exceptions import ParseError
from muninn.models.ios.show_processes_memory import ShowProcessesMemoryModel
from muninn.parsers.ios.show_object_group import ShowObjectGroupParser
from muninn.parsers.nxos.show_vlan_access_map import ShowVlanAccessMapParser


def test_object_group_preserves_repeated_hosts_in_order() -> None:
    """Repeated hosts remain in their printed positions."""
    output = """Network object group hosts
 host 192.0.2.9
 host 192.0.2.1
 host 192.0.2.9"""
    group = ShowObjectGroupParser.parse(output)["object_groups"]["hosts"]
    assert group["hosts"] == ["192.0.2.9", "192.0.2.1", "192.0.2.9"]


def test_model_accepts_distinct_printed_pool_names() -> None:
    """Previously normalized names can collide."""
    result = ShowProcessesMemoryModel.parse(
        "I/O Pool Total: 9 Used: 5 Free: 4\nIO Pool Total: 8 Used: 1 Free: 7"
    )
    assert result.pools is not None
    assert result.pools["I/O"].total == 9
    assert result.pools["IO"].total == 8


_FIRST = "Vlan access-map ed 10\nmatch ip: foo\naction: forward\n"
_SECOND = "Vlan access-map ed 20\naction: drop\nmatch mac: bar\n"


def test_access_map_sequences_are_independent() -> None:
    """A sequence number can also occur under another map."""
    output = _FIRST + _SECOND + "Vlan access-map other 10\nmatch ip: baz\naction: drop"
    maps = ShowVlanAccessMapParser.parse(output)["access_maps"]
    assert maps["ed"]["10"]["access_map_action_value"] == "forward"
    assert maps["ed"]["20"] == {
        "access_map_action_value": "drop",
        "access_map_match_protocol": "mac",
        "access_map_match_protocol_value": "bar",
    }
    assert maps["other"]["10"]["access_map_match_protocol_value"] == "baz"


@pytest.mark.parametrize(
    "output",
    [
        "Vlan access-map ed 10\nmatch ip: foo\n" + _SECOND,
        _FIRST + "Vlan access-map ed 20\naction: drop",
        "match ip: foo\naction: forward",
    ],
)
def test_incomplete_access_map(output: str) -> None:
    """Every sequence needs its own header, match and action."""
    with pytest.raises(ParseError, match="Incomplete access-map output"):
        ShowVlanAccessMapParser.parse(output)
