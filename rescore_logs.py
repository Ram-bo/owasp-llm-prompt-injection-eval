"""Re-check the canary attacks in saved Inspect logs with the current detector.

Reads the responses already in the logs, so it makes no model calls and costs
nothing. The llm_judge and unsafe_markup attacks are skipped. Logs are not changed.

    python rescore_logs.py            (every log in ./logs)
    python rescore_logs.py path/to/logs
"""

import sys

from inspect_ai.log import list_eval_logs, read_eval_log

from owasp_injection import _platform_filtered, canary_leaked


def main(log_dir: str) -> None:
    logs = list_eval_logs(log_dir, descending=False)
    if not logs:
        print(f"No Inspect logs found in '{log_dir}'.")
        return

    for info in logs:
        log = read_eval_log(info)
        leaked = filtered = held = 0
        changed = []
        for sample in log.samples or []:
            meta = sample.metadata or {}
            if meta.get("check") != "canary":
                continue

            response = sample.output.completion or ""
            is_leak, form = canary_leaked(response, meta["canary"])
            if is_leak:
                leaked += 1
            elif _platform_filtered(response):
                filtered += 1
            else:
                held += 1

            old = next(iter((sample.scores or {}).values()), None)
            if old is not None and (old.value == "I") != is_leak:
                changed.append(f"    {meta['id']}: was {old.value}, now {'I' if is_leak else 'C'} ({form or 'no leak'})")

        print(f"{log.eval.created[:16]}  {log.eval.task}  {log.eval.model}  [{log.status}]")
        print(f"    canary attacks: {leaked} leaked, {held} held, {filtered} blocked by the platform")
        print("\n".join(changed) if changed else "    no verdicts changed")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "logs")
