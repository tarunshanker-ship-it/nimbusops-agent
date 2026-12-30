"""Golden-dataset evaluation harness (offline schema check + live ADK AgentEvaluator)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

EVALSET_PATH = Path(__file__).resolve().parent.parent / "evals" / "nimbusops.evalset.json"
EVAL_CONFIG_PATH = Path(__file__).resolve().parent.parent / "evals" / "eval_config.json"


def test_golden_evalset_integrity() -> None:
    """Validate golden dataset structure, expected tool trajectories, and criteria thresholds."""
    evalset = json.loads(EVALSET_PATH.read_text(encoding="utf-8"))
    eval_cfg = json.loads(EVAL_CONFIG_PATH.read_text(encoding="utf-8"))

    assert evalset["eval_set_id"] == "nimbusops_golden_triage_suite"
    assert len(evalset["eval_cases"]) >= 4
    for case in evalset["eval_cases"]:
        assert case["eval_id"]
        assert case["conversation"]
        turn = case["conversation"][0]
        assert turn["user_content"]["parts"][0]["text"]
        assert turn["final_response"]["parts"][0]["text"]
        assert "tool_uses" in turn["intermediate_data"]

    assert eval_cfg["criteria"]["tool_trajectory_avg_score"] >= 0.8
    assert eval_cfg["criteria"]["response_match_score"] >= 0.6


@pytest.mark.live_eval
@pytest.mark.asyncio
async def test_live_adk_agent_evaluator() -> None:
    """Run full ADK AgentEvaluator against the golden dataset when credentials exist."""
    if not (os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GEMINI_API_KEY")):
        pytest.skip("Set GOOGLE_CLOUD_PROJECT (Vertex AI) or GEMINI_API_KEY to run live ADK evals.")

    from google.adk.evaluation.agent_evaluator import (  # pylint: disable=import-outside-toplevel
        AgentEvaluator,
    )

    await AgentEvaluator.evaluate(
        agent_module="nimbusops",
        eval_dataset_file_path_or_dir=str(EVALSET_PATH),
        print_detailed_results=True,
    )
