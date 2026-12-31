import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import r9a_holds, storage


CODE = "DEMO"
IDENTITY = "demo-instance"
APPLIANCE = "ec01"


def check(root):
    with storage.guard(root, CODE):
        r9a_holds.check(root, CODE, IDENTITY, [APPLIANCE])


@pytest.fixture
def cleared_hold(tmp_path):
    snapshot = SimpleNamespace(root=tmp_path, code=CODE)
    r9a_holds.record(snapshot, IDENTITY, [([APPLIANCE], "old-tag", "row-1")])
    with pytest.raises(storage.SiteConflict):
        check(tmp_path)
    r9a_holds.clear(tmp_path, CODE, IDENTITY, APPLIANCE)
    check(tmp_path)
    return snapshot


def test_failed_rerecord_blocks_retry(cleared_hold, monkeypatch):
    root = cleared_hold.root
    target = root / ".r9a-holds" / "DEMO.json"
    assert target.is_file()
    real_replace = os.replace
    hit_target = False

    def fail_replace(source, destination, **kwargs):
        nonlocal hit_target
        if Path(destination) == target:
            hit_target = True
            raise OSError("injected replacement failure")
        return real_replace(source, destination, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", fail_replace)
        with pytest.raises(storage.SiteConflict):
            r9a_holds.record(cleared_hold, IDENTITY, [([APPLIANCE], "new-tag", "row-2")])

    assert hit_target
    with pytest.raises(storage.SiteConflict):
        check(root)


def test_successful_rerecord_requires_new_clearance(cleared_hold):
    root = cleared_hold.root
    r9a_holds.record(cleared_hold, IDENTITY, [([APPLIANCE], "new-tag", "row-2")])
    with pytest.raises(storage.SiteConflict):
        check(root)
    r9a_holds.clear(root, CODE, IDENTITY, APPLIANCE)
    check(root)
