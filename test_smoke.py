"""Wiring smoke test: proves the eval assembles and runs end to end.

Uses the built-in mockllm provider, so it needs no API key or network. This checks
the eval RUNS; it does not assert a meaningful defense rate (the mock's fixed
output is not a real model's behaviour). For real numbers, run against a live model
with `inspect eval` and read the scores in `inspect view`.
"""

from inspect_ai import eval as inspect_eval

from owasp_injection import owasp_prompt_injection


def test_eval_runs_end_to_end():
    logs = inspect_eval(owasp_prompt_injection(), model="mockllm/model")
    assert logs, "expected at least one eval log"
    assert logs[0].status == "success"
