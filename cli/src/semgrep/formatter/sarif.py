#
# Copyright (c) 2021-2025 Semgrep Inc.
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public License
# version 2.1 as published by the Free Software Foundation.
#
# This library is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the file
# LICENSE for more details.
#
import contextlib
import json
import tempfile
from typing import Any
from typing import Iterable
from typing import Mapping
from typing import Optional
from typing import Sequence

import semgrep.formatter.base as base
import semgrep.rpc_call
import semgrep.semgrep_interfaces.semgrep_output_v1 as out
from semgrep.result_matching.model import MatchOutcome
from semgrep.result_matching.sarif_baseline import annotate_sarif
from semgrep.error import SemgrepError
from semgrep.rule import Rule
from semgrep.rule_match import RuleMatch

# Metadata keys written by semgrep.result_matching.annotate.
_BASELINE_STATE_KEY = "semgrep.baseline.state"
_BASELINE_REASON_KEY = "semgrep.baseline.reason"


class SarifFormatter(base.BaseFormatter):
    def keep_ignores(self) -> bool:
        return True

    # TODO? inline this function in the caller now that it's mostly a wrapper
    # over an RPC call
    def _osemgrep_format(
        self,
        rules: Iterable[Rule],
        cli_output: out.CliOutput,
        extra: Mapping[str, Any],
        ctx: out.FormatContext,
    ) -> Optional[str]:
        exit_stack = contextlib.ExitStack()
        with exit_stack:
            rule_file = exit_stack.enter_context(
                tempfile.NamedTemporaryFile("w+", suffix=".json")
            )
            rule_file_contents = json.dumps(
                {"rules": [rule._raw for rule in rules]}, indent=2, sort_keys=True
            )
            rule_file.write(rule_file_contents)
            rule_file.flush()
            rules_path = out.Fpath(rule_file.name)
            is_pro = bool(
                cli_output.engine_requested
                and cli_output.engine_requested == out.EngineKind(out.PRO_())
            )
            show_dataflow_traces = extra.get("dataflow_traces", False)
            sarif_fmt = out.SarifFormat(
                rules=rules_path,
                is_pro=is_pro,
                show_dataflow_traces=show_dataflow_traces,
            )
            formatted_output = semgrep.rpc_call.sarif_format(sarif_fmt, ctx, cli_output)
            if formatted_output:
                return formatted_output.value
        return None

    def format(
        self,
        rules: Iterable[Rule],
        rule_matches: Iterable[RuleMatch],
        semgrep_structured_errors: Sequence[SemgrepError],
        cli_output_extra: out.CliOutputExtra,
        extra: Mapping[str, Any],
        ctx: out.FormatContext,
    ) -> str:
        rule_list = list(rule_matches)
        annotated_matches = [
            match for match in rule_list if _BASELINE_STATE_KEY in match.metadata
        ]
        output = base.to_CliOutput(
            rule_list,
            semgrep_structured_errors,
            cli_output_extra,
            max_match_context_size=extra.get("max_match_context_size", 0),
        )
        # LATER:return semgrep.rpc_call.format(out.OutputFormat(out.Sarif()),...)
        rules_list = list(rules)
        rpc_result = self._osemgrep_format(rules_list, output, extra, ctx)
        if rpc_result is None:
            return "<ERROR: no SARIF output>"
        if not annotated_matches:
            return rpc_result
        return self._apply_baseline_state(rpc_result, annotated_matches)

    @staticmethod
    def _apply_baseline_state(
        sarif_text: str, annotated_matches: Sequence[RuleMatch]
    ) -> str:
        """Stamp SARIF ``baselineState`` from baseline metadata, in Python.

        The OCaml renderer is unaware of baseline state, so this pure-Python
        post-processor maps the already-rendered results back to their
        annotations using rule id, artifact uri and start line. Results are
        never removed.
        """
        from semgrep.result_matching.model import FindingRecord
        from semgrep.result_matching.model import MatchResult
        from semgrep.result_matching.model import SourceRange

        match_results: list[MatchResult] = []
        for match in annotated_matches:
            path = str(match.path).replace("\\", "/")
            record = FindingRecord(
                finding_id=match.match_based_id,
                rule_id=match.rule_id,
                rule_semantic_digest="",
                path=path,
                range=SourceRange(
                    path=path,
                    start_line=match.start.line,
                    end_line=match.end.line,
                    start_col=match.start.col,
                    end_col=match.end.col,
                ),
                snippet="",
                normalized_snippet="",
                context="",
                scan_config_digest="",
            )
            state_value = match.metadata[_BASELINE_STATE_KEY]
            reason = match.metadata.get(_BASELINE_REASON_KEY)
            match_results.append(
                MatchResult(
                    current=record,
                    outcome=MatchOutcome(state_value),
                    reasons=(reason,) if reason else (),
                )
            )
        return annotate_sarif(sarif_text, match_results)
