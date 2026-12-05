"""Deterministic, manifest-driven SD-WAN site-build pipeline (issue #6).

Scripts, not LLM: every artifact is a pure function of a schema-v2 manifest
(``docs/manifest-schema.md``) plus a source EVE lab and the proven reference
payloads under the scratch directory.  Nothing here performs a network call in
dry-run mode; live execution paths exist but are refused by the HTTP shim.
"""

from .ctx import BuildContext
from .manifest import ManifestError, load_manifest, validate_manifest

__all__ = ["BuildContext", "ManifestError", "load_manifest", "validate_manifest"]
