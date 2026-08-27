"""rung: a verification-evidence framework (shared vocabulary, evidence-bundle
schema, declarative policy, and a deterministic stdlib-only gate).

The runtime is stdlib-only and dependency-free; the build backend named in
pyproject.toml is a build-time tool, not a runtime dependency. `__version__` is
the single source of truth for the package version: the build backend reads it
dynamically, and `rung version` prints it rather than restating it, alongside the
schema major, the gate sha256, and the resolved paths."""

__version__ = "0.7.1"

__all__ = ["__version__"]
