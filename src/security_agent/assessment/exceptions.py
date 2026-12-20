"""Typed errors raised while validating or persisting assessments."""


class AssessmentPersistenceError(RuntimeError):
    """Base error for Assessment persistence failures."""


class AssessmentTransactionError(AssessmentPersistenceError):
    """The caller did not provide an active physical SQLite transaction."""


class AssessmentReadTransactionError(RuntimeError):
    """An Assessment physical SQLite read transaction could not be opened."""


class AssessmentInputValidationError(AssessmentPersistenceError, ValueError):
    """An Assessment draft or one of its inputs is invalid."""


class AssessmentIntegrityError(AssessmentPersistenceError):
    """Persisted references violate the requested Assessment scope."""


class AssessmentInventoryVersionSchemeError(AssessmentInputValidationError):
    """A stored Inventory version has no explicitly configured scheme."""


class AssessmentHashError(AssessmentPersistenceError, ValueError):
    """A value cannot be normalized or hashed under the declared scheme."""


class AssessmentSemanticsError(AssessmentPersistenceError):
    """The Assessment semantics/build identity cannot be computed.

    Raised fail-closed when a source file required for the identity digest
    is missing, so an incomplete code tree can never produce a receipt.
    """
