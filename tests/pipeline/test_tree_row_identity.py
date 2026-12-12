"""[2026-12-12 live ALP1] Appliance-tree identity must be SITE-SCOPED.

Live failure chain (build ``1f070972``, 19:01Z): ``BuildContext.ne_pk_start``
defaults to 19, so a site created without an explicit start plans
``19.NE``/``20.NE`` — which are Spring-Taylor's boxes in the live tree.
``mac_assign`` therefore "found" ALP1 enrolled, took its zero-console fast
path (no MACs written), and ``ecv_register`` then died claiming an orch
inconsistency for boxes that were never in the tree at all.

Contract: the HOSTNAME is authoritative (rendered from the site name). A
planned nePk only counts for a row that carries no site or our own code.
"""
from __future__ import annotations

from typing import Any, Mapping

from pipeline.stages.orch_group import tree_row_is_ours


class _Ctx:
    """Just enough BuildContext for the identity check."""

    code = "ALP1"
    hostnames = {"ec01": "Alpharetta-Taylor-EC01",
                 "ec02": "Alpharetta-Taylor-EC02"}

    def ne_pk(self, appliance: str) -> str:
        return "19.NE" if appliance == "ec01" else "20.NE"


def _row(**fields: Any) -> Mapping[str, Any]:
    return dict(fields)


def test_a_same_numbered_box_of_another_site_is_not_ours() -> None:
    """The exact live rows that fooled mac_assign."""
    spring = _row(nePk="19.NE", hostName="Spring-Taylor-EC01", site="SPR1")
    assert tree_row_is_ours(_Ctx(), spring, "ec01") is False
    assert tree_row_is_ours(_Ctx(), spring, "ec02") is False


def test_our_hostname_wins_regardless_of_ne_pk() -> None:
    row = _row(nePk="57.NE", hostName="Alpharetta-Taylor-EC01", site="ALP1")
    assert tree_row_is_ours(_Ctx(), row, "ec01") is True
    # hostname case never matters
    lower = _row(nePk="57.NE", hostName="alpharetta-taylor-ec02", site="alp1")
    assert tree_row_is_ours(_Ctx(), lower, "ec02") is True


def test_ne_pk_counts_only_without_a_conflicting_site() -> None:
    bare = _row(nePk="19.NE", hostName="ECV-USJJ2", site="")
    assert tree_row_is_ours(_Ctx(), bare, "ec01") is True
    ours = _row(nePk="19.NE", hostName="whatever", site="ALP1")
    assert tree_row_is_ours(_Ctx(), ours, "ec01") is True


def test_nested_appliance_info_is_read() -> None:
    row = _row(nePk="99.NE", applianceInfo={
        "hostname": "Alpharetta-Taylor-EC02", "site": "ALP1"})
    assert tree_row_is_ours(_Ctx(), row, "ec02") is True
    foreign = _row(nePk="20.NE", applianceInfo={
        "hostname": "Spring-Taylor-EC02", "site": "SPR1"})
    assert tree_row_is_ours(_Ctx(), foreign, "ec02") is False


def test_an_unrelated_box_matches_nothing() -> None:
    other = _row(nePk="13.NE", hostName="Orlando-Taylor-EC01", site="ORL1")
    assert tree_row_is_ours(_Ctx(), other, "ec01") is False
    assert tree_row_is_ours(_Ctx(), other, "ec02") is False
