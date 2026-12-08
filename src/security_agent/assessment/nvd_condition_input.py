"""Build ConditionEvaluator inputs from one saved NVD revision payload."""

from collections.abc import Mapping, Sequence

from security_agent.assessment.claim_context_preparation import (
    PreparedClaimComponentContext,
)
from security_agent.assessment.claim_evaluation import (
    InventoryComponentData,
)
from security_agent.assessment.condition_evaluation import (
    ConditionEvaluationInput,
    ConditionStructureError,
    ConfigurationConditionInput,
    ExpressionCompleteness,
    LeafConditionInput,
    LogicalOperator,
    NodeConditionInput,
    SourceFieldValue,
    UnknownConditionInput,
)
from security_agent.assessment.exceptions import AssessmentIntegrityError
from security_agent.assessment.selection import SelectedClaim
from security_agent.assessment.selection_coverage import (
    ExtractorApplicability,
    ExtractorCoverageResult,
    SelectionCoverageStatus,
)


_NVD_SOURCE_CODE = "nvd"
_NVD_EXTRACTOR_CODE = "nvd-cpe"
_NVD_EXTRACTOR_VERSION = "1"
_CONFIGURATION_FIELDS = frozenset({"operator", "negate", "nodes"})
_NODE_FIELDS = frozenset({"operator", "negate", "cpeMatch"})
_MATCH_FIELDS = frozenset(
    {
        "vulnerable",
        "criteria",
        "matchCriteriaId",
        "versionStartIncluding",
        "versionStartExcluding",
        "versionEndIncluding",
        "versionEndExcluding",
    }
)
_OPERATORS = frozenset(operator.value for operator in LogicalOperator)


class NvdConditionInputBuilder:
    """Translate saved NVD ``configurations`` into existing condition DTOs.

    The caller must load ``payload`` through ``SourceRecordRevisionPayloadLoader``
    using the SourceRecord and Revision IDs from ``coverage_entry.expectation``.
    """

    def build(
        self,
        payload: Mapping[str, object],
        *,
        vulnerability_id: int,
        source_record_revision_id: int,
        coverage_entry: ExtractorCoverageResult,
        component: InventoryComponentData,
        prepared_contexts: Sequence[PreparedClaimComponentContext],
    ) -> ConditionEvaluationInput:
        _require_positive_id(vulnerability_id, "vulnerability_id")
        _require_positive_id(source_record_revision_id, "source_record_revision_id")
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping loaded from a saved Revision.")
        if not isinstance(coverage_entry, ExtractorCoverageResult):
            raise TypeError("coverage_entry must be an ExtractorCoverageResult.")
        if not isinstance(component, InventoryComponentData):
            raise TypeError("component must be an InventoryComponentData.")
        if not isinstance(prepared_contexts, Sequence):
            raise TypeError(
                "prepared_contexts must be a sequence of PreparedClaimComponentContext values."
            )

        expectation = coverage_entry.expectation
        if (
            expectation.source_code != _NVD_SOURCE_CODE
            or expectation.extractor_code != _NVD_EXTRACTOR_CODE
            or expectation.extractor_version != _NVD_EXTRACTOR_VERSION
        ):
            raise AssessmentIntegrityError(
                "Coverage entry is not for the supported NVD CPE extractor pair."
            )
        if (
            expectation.applicability is not ExtractorApplicability.APPLICABLE
            or coverage_entry.selection_status
            not in (
                SelectionCoverageStatus.SELECTED,
                SelectionCoverageStatus.COMPLETED_EMPTY,
            )
            or not coverage_entry.selection_complete
            or coverage_entry.selected_extraction_id is None
            or expectation.latest_revision_id != source_record_revision_id
        ):
            raise AssessmentIntegrityError(
                "NVD condition input requires a completed selection for the exact Revision."
            )

        selected_claims = coverage_entry.selected_claims
        claims_by_id = {claim.claim_id: claim for claim in selected_claims}
        if len(claims_by_id) != len(selected_claims):
            raise AssessmentIntegrityError(
                "NVD Coverage contains duplicate selected Claim IDs."
            )
        if any(claim.vulnerability_id != vulnerability_id for claim in selected_claims):
            raise AssessmentIntegrityError(
                "NVD Coverage contains a Claim for another Vulnerability."
            )

        contexts = tuple(prepared_contexts)
        if any(
            not isinstance(item, PreparedClaimComponentContext) for item in contexts
        ):
            raise TypeError(
                "prepared_contexts must contain PreparedClaimComponentContext values."
            )
        contexts_by_id: dict[int, PreparedClaimComponentContext] = {}
        for item in contexts:
            claim = item.selected_claim
            source_context = item.source_context
            if claim.claim_id in contexts_by_id:
                raise AssessmentIntegrityError(
                    "Prepared NVD contexts contain duplicate Claim IDs."
                )
            if (
                claims_by_id.get(claim.claim_id) != claim
                or item.component != component
                or item.applicability.claim.selected_claim != claim
                or item.applicability.component != component.ref
                or claim.source_record_id != expectation.source_record_id
                or claim.source_record_revision_id != source_record_revision_id
                or claim.extraction_id != coverage_entry.selected_extraction_id
                or source_context.source_code != expectation.source_code
                or source_context.revision_number != expectation.latest_revision_number
                or source_context.extractor_code != expectation.extractor_code
                or source_context.extractor_version != expectation.extractor_version
                or source_context.semantic_role != expectation.semantic_role
            ):
                raise AssessmentIntegrityError(
                    "Prepared Claim provenance/component does not match exact NVD Coverage."
                )
            contexts_by_id[claim.claim_id] = item
        if set(contexts_by_id) != set(claims_by_id):
            raise AssessmentIntegrityError(
                "Prepared contexts must contain every current NVD Claim exactly once."
            )

        configurations, completeness, reasons = _configurations(payload)
        return ConditionEvaluationInput(
            vulnerability_id=vulnerability_id,
            source_record_id=expectation.source_record_id,
            source_record_revision_id=source_record_revision_id,
            extraction_id=coverage_entry.selected_extraction_id,
            component=component.ref,
            configurations=configurations,
            applicability_results=tuple(
                contexts_by_id[claim.claim_id].applicability
                for claim in selected_claims
            ),
            expression_completeness=completeness,
            completeness_reasons=reasons,
        )


def _configurations(
    payload: Mapping[str, object],
) -> tuple[
    tuple[ConfigurationConditionInput, ...],
    ExpressionCompleteness,
    tuple[str, ...],
]:
    if "configurations" not in payload:
        return (), ExpressionCompleteness.UNKNOWN, ("nvd_configurations_missing",)
    raw_configurations = payload["configurations"]
    if not isinstance(raw_configurations, list):
        raise ConditionStructureError("NVD configurations must be an array.")
    if not raw_configurations:
        return (), ExpressionCompleteness.UNKNOWN, ("nvd_configurations_empty",)

    configurations: list[ConfigurationConditionInput] = []
    for configuration_index, raw_configuration in enumerate(raw_configurations):
        locator = "/configurations/{}".format(configuration_index)
        if not isinstance(raw_configuration, Mapping):
            raise ConditionStructureError(
                "NVD configuration must be an object at {}.".format(locator)
            )
        if "nodes" not in raw_configuration or not isinstance(
            raw_configuration["nodes"], list
        ):
            raise ConditionStructureError(
                "NVD configuration nodes must be an array at {}/nodes.".format(locator)
            )

        raw_nodes = raw_configuration["nodes"]
        config_completeness = ExpressionCompleteness.COMPLETE
        unknown_config_fields = set(raw_configuration) - _CONFIGURATION_FIELDS
        if unknown_config_fields:
            config_completeness = ExpressionCompleteness.INCOMPLETE
        operator = _field(raw_configuration, "operator")
        if operator.present and not _valid_operator(operator):
            config_completeness = ExpressionCompleteness.INCOMPLETE
        elif not operator.present and len(raw_nodes) > 1:
            config_completeness = ExpressionCompleteness.INCOMPLETE
        negate = _field(raw_configuration, "negate")
        if negate.present and (not negate.valid or type(negate.value) is not bool):
            config_completeness = ExpressionCompleteness.INCOMPLETE

        nodes: list[NodeConditionInput] = []
        for node_index, raw_node in enumerate(raw_nodes):
            node_locator = locator + "/nodes/{}".format(node_index)
            if not isinstance(raw_node, Mapping):
                raise ConditionStructureError(
                    "NVD node must be an object at {}.".format(node_locator)
                )
            if "children" in raw_node:
                raise ConditionStructureError(
                    "Recursive NVD nodes are unsupported at {}.".format(node_locator)
                )
            if "operator" not in raw_node or raw_node["operator"] is None:
                raise ConditionStructureError(
                    "NVD node operator is required at {}/operator.".format(node_locator)
                )
            if "cpeMatch" not in raw_node or not isinstance(raw_node["cpeMatch"], list):
                raise ConditionStructureError(
                    "NVD node cpeMatch must be an array at {}/cpeMatch.".format(
                        node_locator
                    )
                )

            raw_matches = raw_node["cpeMatch"]
            node_completeness = ExpressionCompleteness.COMPLETE
            node_operator = _field(raw_node, "operator")
            if not _valid_operator(node_operator):
                node_completeness = ExpressionCompleteness.INCOMPLETE
            node_negate = _field(raw_node, "negate")
            if node_negate.present and (
                not node_negate.valid or type(node_negate.value) is not bool
            ):
                node_completeness = ExpressionCompleteness.INCOMPLETE
            if set(raw_node) - _NODE_FIELDS:
                node_completeness = ExpressionCompleteness.INCOMPLETE

            leaves: list[LeafConditionInput] = []
            unknown_conditions: list[UnknownConditionInput] = []
            for match_index, raw_match in enumerate(raw_matches):
                match_locator = node_locator + "/cpeMatch/{}".format(match_index)
                if not isinstance(raw_match, Mapping):
                    node_completeness = ExpressionCompleteness.INCOMPLETE
                    unknown_conditions.append(
                        UnknownConditionInput(
                            match_locator, "nvd_cpe_match_not_object"
                        )
                    )
                    continue

                match_fields = {
                    name: _field(raw_match, name)
                    for name in ("criteria", "matchCriteriaId", "vulnerable")
                }
                if (
                    not _valid_string_or_absent(match_fields["criteria"])
                    or not _valid_string_or_absent(match_fields["matchCriteriaId"])
                    or not _valid_bool_or_absent(match_fields["vulnerable"])
                    or set(raw_match) - _MATCH_FIELDS
                ):
                    node_completeness = ExpressionCompleteness.INCOMPLETE
                leaves.append(
                    LeafConditionInput(
                        cpe_match_index=match_index,
                        source_locator=match_locator,
                        criteria=match_fields["criteria"],
                        match_criteria_id=match_fields["matchCriteriaId"],
                        vulnerable=match_fields["vulnerable"],
                    )
                )
            nodes.append(
                NodeConditionInput(
                    node_index=node_index,
                    operator=node_operator,
                    leaves=tuple(leaves),
                    negate=node_negate,
                    completeness=node_completeness,
                    unknown_conditions=tuple(unknown_conditions),
                    cpe_match_count=len(raw_matches),
                )
            )
        configurations.append(
            ConfigurationConditionInput(
                configuration_index=configuration_index,
                nodes=tuple(nodes),
                operator=operator,
                negate=negate,
                completeness=config_completeness,
                unlocalized_completeness=bool(unknown_config_fields),
            )
        )
    return tuple(configurations), ExpressionCompleteness.COMPLETE, ()


def _field(mapping: Mapping[str, object], name: str) -> SourceFieldValue:
    present = name in mapping
    try:
        return SourceFieldValue.from_json(mapping.get(name), present=present)
    except (TypeError, ValueError, RecursionError) as error:
        raise ConditionStructureError(
            "NVD field cannot be represented as JSON at {}.".format(name)
        ) from error


def _valid_operator(field: SourceFieldValue) -> bool:
    return field.valid and isinstance(field.value, str) and field.value in _OPERATORS


def _valid_string_or_absent(field: SourceFieldValue) -> bool:
    return not field.present or (field.valid and isinstance(field.value, str))


def _valid_bool_or_absent(field: SourceFieldValue) -> bool:
    return not field.present or (field.valid and type(field.value) is bool)


def _require_positive_id(value: object, name: str) -> None:
    if type(value) is not int or value <= 0:
        raise ValueError("{} must be a positive integer.".format(name))


__all__ = ["NvdConditionInputBuilder"]
