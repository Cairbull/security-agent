"""Immutable Assessment Policy rules for source extractor selection."""

from dataclasses import dataclass

from security_agent.assessment.condition_evaluation import (
    ConditionDeclaration,
    ConditionStructure,
)
from security_agent.assessment.selection_coverage import (
    ClaimSemanticRole,
    ExtractorApplicability,
)


@dataclass(frozen=True)
class SourceExtractorRule:
    """One exact Assessment rule for a source and extractor version."""

    source_code: str
    extractor_code: str
    extractor_version: str
    applicability: ExtractorApplicability
    semantic_role: ClaimSemanticRole
    condition_structure: ConditionStructure = ConditionStructure.SOURCE_TREE

    def __post_init__(self) -> None:
        for name in ("source_code", "extractor_code", "extractor_version"):
            _require_nonempty_text(getattr(self, name), name)
        if not isinstance(self.applicability, ExtractorApplicability):
            raise TypeError("applicability must be an ExtractorApplicability.")
        if not isinstance(self.semantic_role, ClaimSemanticRole):
            raise TypeError("semantic_role must be a ClaimSemanticRole.")
        if not isinstance(self.condition_structure, ConditionStructure):
            raise TypeError("condition_structure must be a ConditionStructure.")


@dataclass(frozen=True)
class AssessmentPolicy:
    """Versioned immutable source-to-extractor Assessment configuration."""

    policy_version: str
    rules: tuple[SourceExtractorRule, ...] = ()

    def __post_init__(self) -> None:
        _require_nonempty_text(self.policy_version, "policy_version")
        try:
            rules = tuple(self.rules)
        except TypeError as error:
            raise TypeError(
                "rules must be an iterable of SourceExtractorRule values."
            ) from error
        if any(not isinstance(rule, SourceExtractorRule) for rule in rules):
            raise TypeError("rules must contain SourceExtractorRule values.")

        rules_by_key: dict[tuple[str, str, str], SourceExtractorRule] = {}
        declarations: dict[tuple[str, str, str], ConditionDeclaration] = {}
        for rule in rules:
            key = (rule.source_code, rule.extractor_code, rule.extractor_version)
            existing = rules_by_key.get(key)
            if existing is not None:
                if existing != rule:
                    raise ValueError(
                        "conflicting Assessment Policy rules for the same exact pair."
                    )
                raise ValueError(
                    "duplicate Assessment Policy rule for the same exact pair."
                )
            rules_by_key[key] = rule
            declarations[key] = ConditionDeclaration(rule)

        object.__setattr__(self, "rules", tuple(sorted(rules, key=_rule_sort_key)))
        object.__setattr__(self, "_declaration_by_key", declarations)

    def rule_for(
        self,
        source_code: str,
        extractor_code: str,
        extractor_version: str,
    ) -> SourceExtractorRule | None:
        """Return only a rule matching the complete source/extractor/version key."""
        for name, value in (
            ("source_code", source_code),
            ("extractor_code", extractor_code),
            ("extractor_version", extractor_version),
        ):
            _require_nonempty_text(value, name)
        return next(
            (
                rule
                for rule in self.rules
                if rule.source_code == source_code
                and rule.extractor_code == extractor_code
                and rule.extractor_version == extractor_version
            ),
            None,
        )

    def declaration_for(
        self,
        source_code: str,
        extractor_code: str,
        extractor_version: str,
    ) -> ConditionDeclaration | None:
        """Return this policy's issued declaration for the exact triple."""
        rule = self.rule_for(source_code, extractor_code, extractor_version)
        if rule is None:
            return None
        return self._declaration_by_key[
            (source_code, extractor_code, extractor_version)
        ]


def _rule_sort_key(rule: SourceExtractorRule) -> tuple[str, str, str]:
    return rule.source_code, rule.extractor_code, rule.extractor_version


def _require_nonempty_text(value: object, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be non-empty text.".format(name))


__all__ = ["AssessmentPolicy", "SourceExtractorRule"]
