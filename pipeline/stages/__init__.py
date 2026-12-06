"""Common stage interface: ``run(ctx, io) -> StageResult``.

Every stage is a pure function from a :class:`~pipeline.ctx.BuildContext` to
artifacts written under ``out/`` plus a summary string.  ``StageIO`` carries
the dry-run flag and an HTTP shim that **raises** in dry-run, so no stage can
accidentally reach the network during a test or a pre-flight run.

Secrets policy (hard rule from the real builds): credentials come from env
vars (``ORCH_HOST``, ``ORCH_API_KEY``, ``MIST_TOKEN``, ``MIST_ORG_ID``,
``EVE_HOST``, ``EVE_USER``, ``EVE_PASS``, ``CLOUD_PORTAL_ACCOUNT_KEY``) and
their values are never written to an artifact or a log line — placeholders
such as ``<MIST_TOKEN>`` are emitted instead.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..manifest import LANES

#: Canonical execution order (also the ``--stages`` vocabulary).  The two
#: declarative-path stages (#19 preconfig ZTP, #20 Mist switch template) sit
#: in the order here but are NOT part of the proven ``wizard`` default run —
#: see :func:`stages_for_lane`.
STAGE_ORDER: tuple[str, ...] = (
    "eve_lab",
    "orch_group",
    "orch_deploy",
    "preconfig_ztp",
    "orch_extras",
    "mist_site",
    "mist_switch_template",
    "console_plan",
    "verify",
)

#: Stages only the ``preconfig_ztp`` lane runs by default.  The ``wizard``
#: lane keeps the exact seven-stage proven run (golden assertion), so these
#: two must never join its default set.
DECLARATIVE_STAGES: tuple[str, ...] = ("preconfig_ztp", "mist_switch_template")


def stages_for_lane(lane: str | None) -> tuple[str, ...]:
    """Default stage set for a deployment lane.

    ``wizard`` (default) = the proven run, byte-for-byte the pre-#19 stage
    list; ``preconfig_ztp`` = every stage in ``STAGE_ORDER`` (adds the
    declarative EC preconfig + Mist switch template).  An unknown/absent
    lane falls back to the wizard set, so historical manifests keep building
    exactly as before.
    """
    if lane == "preconfig_ztp":
        return STAGE_ORDER
    return tuple(name for name in STAGE_ORDER if name not in DECLARATIVE_STAGES)


class NetworkDisabled(RuntimeError):
    """Raised by the HTTP shim whenever a stage tries the network in dry-run."""


@dataclass
class StageResult:
    """Outcome of one stage."""

    name: str
    ok: bool
    artifacts: list[str]
    summary: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "artifacts": list(self.artifacts),
            "summary": self.summary,
        }


class HttpShim:
    """HTTP front-door for stages.

    In dry-run every call raises :class:`NetworkDisabled` — dry-run artifacts
    must be computable with zero network access.  The live path (never
    exercised by this test suite) issues the request with ``urllib`` using
    caller-supplied headers; it exists so the same stage code can be pointed
    at a real Orchestrator/Mist endpoint without modification.
    """

    def __init__(self, dry_run: bool = True) -> None:
        self.dry_run = dry_run

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: Any = None,
        timeout: float = 30.0,
    ) -> Any:
        if self.dry_run:
            raise NetworkDisabled(
                f"dry-run: refusing {method.upper()} {url} (no network in dry-run)"
            )
        data = None
        request_headers = dict(headers or {})
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(  # noqa: S310 - endpoints come from ctx
            url, data=data, headers=request_headers, method=method.upper()
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = response.read()
        except urllib.error.URLError as exc:  # never echo headers/secrets
            raise RuntimeError(f"{method.upper()} {url} failed: {exc.reason}") from exc
        if not payload:
            return None
        try:
            return json.loads(payload)
        except json.JSONDecodeError:
            return payload.decode("utf-8", errors="replace")


@dataclass
class StageIO:
    """Per-run output helpers handed to every stage."""

    dry_run: bool
    out_dir: Path
    http: HttpShim = field(init=False)

    def __post_init__(self) -> None:
        self.out_dir = Path(self.out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.http = HttpShim(dry_run=self.dry_run)

    def write_json(self, name: str, payload: Any) -> str:
        """Write ``out/<name>`` as pretty JSON; returns the artifact name."""
        path = self.out_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        return name

    def write_text(self, name: str, text: str) -> str:
        path = self.out_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return name

    def read_json(self, name: str) -> Any:
        return json.loads((self.out_dir / name).read_text(encoding="utf-8"))


def load_stage(name: str):
    """Import ``pipeline.stages.<name>`` and return its module."""
    import importlib

    if name not in STAGE_ORDER:
        raise KeyError(f"unknown stage {name!r}; expected one of {STAGE_ORDER}")
    return importlib.import_module(f"{__name__}.{name}")
