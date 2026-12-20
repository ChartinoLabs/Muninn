"""Check omissions that the scalar defaults test cannot detect."""

from pathlib import Path

import pytest

from muninn import Muninn


def _capture(directory: str, case: str = "001") -> str:
    root = Path(__file__).parent / "cisco_iosxr" / directory
    return next(root.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("directory", "case", "last_line", "path", "field"),
    [
        (
            "show_configuration_rollback_changes_last",
            "001",
            "IOS XR Configuration",
            (),
            "sections",
        ),
        ("show_context", "001", "node0_0_CPU0", ("nodes", "node0_0_CPU0"), "contexts"),
        (
            "show_filesystem",
            "001",
            "node0_RP0_CPU0",
            ("nodes", "node0_RP0_CPU0"),
            "filesystems",
        ),
        ("show_igmp_summary", "001", "MTE tuple count", (), "interfaces"),
        (
            "show_install_active",
            "001",
            "Active Packages:",
            ("nodes", "0/RP0/CPU0"),
            "active_packages",
        ),
        (
            "show_install_commit_summary",
            "001",
            "Committed Fixes (count",
            (),
            "committed_fixes",
        ),
        (
            "show_install_inactive",
            "001",
            "Owner",
            ("sdrs", "Owner"),
            "inactive_packages",
        ),
        (
            "show_install_inactive",
            "002",
            "inactive package(s) found",
            (),
            "inactive_packages",
        ),
        (
            "show_interfaces",
            "001",
            "No. of members in this bundle",
            ("interfaces", "Bundle-Ether123456"),
            "bundle_members",
        ),
        ("show_interfaces_summary", "001", "ALL TYPES", (), "by_type"),
        (
            "show_evpn_evi_mac_private",
            "002",
            "Num events:",
            ("7", "001b.01ff.0001", "10.196.7.8"),
            "events",
        ),
    ],
)
def test_unreported_collection(
    runtime: Muninn,
    directory: str,
    case: str,
    last_line: str,
    path: tuple[str, ...],
    field: str,
) -> None:
    """A parent heading or positive count alone cannot establish an empty collection."""
    override = Path(__file__).parent / "cisco_iosxr" / directory / "command.txt"
    command = (
        override.read_text().strip()
        if override.exists()
        else directory.replace("_", " ")
    )
    lines = _capture(directory, case).splitlines()
    end = next(i for i, line in enumerate(lines) if last_line in line)
    result = runtime.parse("ios-xr", command, "\n".join(lines[: end + 1]))
    for key in path:
        result = result[key]
    assert field not in result


def test_cef_without_path_or_hash_rows(runtime: Muninn) -> None:
    """Preserve the level even when neither forwarding table follows it."""
    text = _capture("show_cef_vrf_srv6_l3vpn_be_ipv6_fd00--3_128_detail")
    result = runtime.parse(
        "ios-xr",
        "show cef vrf SRV6_L3VPN_BE ipv6 fd00::3/128 detail",
        text.partition("[0] via")[0],
    )
    assert result["levels"]["1"] == {"load_distribution": "0"}
    assert "paths" not in result
    assert "hashes" not in result


def test_last_operation_without_current_status(runtime: Muninn) -> None:
    """A previous operation says nothing about work in progress."""
    text = _capture("show_install_request").partition("\n")[2]
    result = runtime.parse("ios-xr", "show install request", text)
    assert result["last_operation"]["state"] == "Success"
    assert "in_progress" not in result
