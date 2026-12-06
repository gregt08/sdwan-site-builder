"""Shared fixtures for the pipeline test package.

The autouse socket guard is the PR #13 review backstop: dry-run safety
rests on stages staying pure, so ANY accidental real network call from
pipeline code under test must fail the suite loudly instead of silently
reaching some LAN host.  DNS resolution is blocked for the same reason.

The fixture now lives in ``tests/conftest.py`` (suite-wide root) so the
app tests are fenced too — including ``test_build.py``'s real in-process
pipeline run.  It is re-exported here by loading that file directly:
``import conftest`` would resolve to THIS module (pytest puts this
directory on sys.path first), and a real ``tests.conftest`` import is
shadowed by an unrelated installed ``tests`` package.  The root fixture
applies to this package anyway; this re-export just keeps the pipeline
package owning its guard explicitly.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

_ROOT_CONFTEST = Path(__file__).resolve().parents[1] / "conftest.py"
_spec = importlib.util.spec_from_file_location("_suite_root_conftest",
                                              _ROOT_CONFTEST)
assert _spec is not None and _spec.loader is not None
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)

_no_real_network = _module._no_real_network  # noqa: F401  (re-export)
