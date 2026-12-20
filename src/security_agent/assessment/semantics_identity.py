"""Runtime identity of the Assessment evaluation semantics and build.

The semantics identity is a SHA-256 digest over the code that determines
what an Assessment decides: every Python source file of the ``assessment``
package, the application composition root, the Ubuntu OVAL affected-product
derivation, plus the explicit production policy/configuration constants and
the hashing/canonicalization scheme, the application package version and the
Python version.

The digest answers "would this build evaluate the same inputs the same
way?". It is deliberately conservative: any change to the hashed sources
changes the digest, even if a particular change does not alter a verdict.
It is computed once per process from the installed source tree and cached;
a missing or empty source fails closed with
``AssessmentSemanticsError`` instead of producing a partial identity.
"""

from hashlib import sha256
from pathlib import Path
import platform

from security_agent import __version__
from security_agent.assessment.exceptions import AssessmentSemanticsError
from security_agent.assessment.hashing import ASSESSMENT_HASH_SCHEME, CanonicalJSON
from security_agent.assessment.production_policy import PRODUCTION_POLICY_VERSION


ASSESSMENT_SEMANTICS_SCHEME = "sa-semantics-v1-sha256"

# Package root: src/security_agent (this module lives in its assessment subpackage).
_PACKAGE_ROOT = Path(__file__).resolve().parents[1]

# Directories whose complete Python source tree determines Assessment
# semantics; every *.py file below them is hashed.
_SEMANTICS_SOURCE_DIRS = (Path("assessment"),)

# Individual modules outside the assessment package that decide Assessment
# results: the composition root and the Ubuntu OVAL derivation.
_SEMANTICS_SOURCE_FILES = (
    Path("application.py"),
    Path("vulnerability") / "ubuntu_oval_affected_products.py",
)

_CACHED_IDENTITY: str | None = None


def _hash_file(path: Path) -> str:
    try:
        return sha256(path.read_bytes()).hexdigest()
    except OSError as error:
        raise AssessmentSemanticsError(
            "Assessment semantics source file is unreadable: {}.".format(path)
        ) from error


def _collect_source_files() -> dict[str, str]:
    """Map every required source path to its content digest, fail-closed."""
    file_hashes: dict[str, str] = {}
    for relative_dir in _SEMANTICS_SOURCE_DIRS:
        directory = _PACKAGE_ROOT / relative_dir
        if not directory.is_dir():
            raise AssessmentSemanticsError(
                "Assessment semantics source directory is missing: {}.".format(directory)
            )
        paths = sorted(path for path in directory.rglob("*.py"))
        if not paths:
            raise AssessmentSemanticsError(
                "Assessment semantics source directory has no Python source: {}.".format(
                    directory
                )
            )
        for path in paths:
            file_hashes[str(path.relative_to(_PACKAGE_ROOT))] = _hash_file(path)
    for relative_file in _SEMANTICS_SOURCE_FILES:
        path = _PACKAGE_ROOT / relative_file
        if not path.is_file():
            raise AssessmentSemanticsError(
                "Assessment semantics source file is missing: {}.".format(path)
            )
        file_hashes[str(relative_file)] = _hash_file(path)
    return dict(sorted(file_hashes.items()))


def compute_semantics_identity() -> str:
    """Compute the semantics/build identity digest for the current source tree.

    Always recomputes; use :func:`get_semantics_identity` for the cached
    per-process value.
    """
    payload = CanonicalJSON.normalize(
        {
            "scheme": ASSESSMENT_SEMANTICS_SCHEME,
            "config": {
                "package_version": __version__,
                "python_version": platform.python_version(),
                "hash_scheme": ASSESSMENT_HASH_SCHEME,
                "policy_version": PRODUCTION_POLICY_VERSION,
            },
            "sources": _collect_source_files(),
        }
    )
    return CanonicalJSON.digest(payload)


def get_semantics_identity() -> str:
    """Return the cached semantics/build identity digest for this process."""
    global _CACHED_IDENTITY
    if _CACHED_IDENTITY is None:
        _CACHED_IDENTITY = compute_semantics_identity()
    return _CACHED_IDENTITY


def reset_semantics_identity_cache() -> None:
    """Drop the cached identity so the next call recomputes it (tests)."""
    global _CACHED_IDENTITY
    _CACHED_IDENTITY = None