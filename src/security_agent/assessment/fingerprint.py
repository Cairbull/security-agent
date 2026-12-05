"""Deterministic fingerprints for an Assessment's selected inputs."""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from security_agent.assessment.dto import AssessmentData, AssessmentDraft, InputDraft
from security_agent.assessment.exceptions import AssessmentHashError
from security_agent.assessment.hashing import ASSESSMENT_HASH_SCHEME, CanonicalJSON

if TYPE_CHECKING:
    from sqlalchemy.engine import Connection

    from security_agent.assessment.hashing import InputContentHasher


@dataclass(frozen=True)
class HashedInput:
    draft: InputDraft
    content_hash: str


class AssessmentFingerprintService:
    """Build a stable input manifest without incorporating the assessment result."""

    def compute_for_draft(
        self,
        connection: "Connection",
        draft: AssessmentDraft,
        content_hasher: "InputContentHasher",
    ) -> tuple[str, tuple[HashedInput, ...]]:
        hashed_inputs = tuple(
            HashedInput(
                item,
                content_hasher.hash_input(connection, item, draft.assessment),
            )
            for item in draft.inputs
        )
        return self.compute(draft.assessment, hashed_inputs), hashed_inputs

    def compute(
        self,
        assessment: AssessmentData,
        inputs: Sequence[HashedInput],
    ) -> str:
        manifest_inputs = []
        for hashed in inputs:
            if len(hashed.content_hash) != 64 or any(
                char not in "0123456789abcdef" for char in hashed.content_hash
            ):
                raise AssessmentHashError("Input content_hash is not lowercase SHA-256 hex.")
            draft = hashed.draft
            manifest_inputs.append(
                {
                    "input_type": draft.input_type,
                    "references": draft.references(),
                    "content_hash": hashed.content_hash,
                    "hash_scheme": ASSESSMENT_HASH_SCHEME,
                    "selection_reason": draft.selection_reason,
                    "descriptor_json": draft.descriptor(),
                }
            )

        # Sort by the full canonical representation; repeated entries are retained.
        manifest_inputs.sort(key=CanonicalJSON.dumps)
        manifest = {
            "fingerprint_scheme": ASSESSMENT_HASH_SCHEME,
            "vulnerability_id": assessment.vulnerability_id,
            "inventory_snapshot_id": assessment.inventory_snapshot_id,
            # policy_version covers the complete Assessment Policy, including
            # source-to-extractor expectations and semantic roles.
            "assessment_policy_version": assessment.policy_version,
            "inputs": manifest_inputs,
        }
        return CanonicalJSON.digest(manifest)
