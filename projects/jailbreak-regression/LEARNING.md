# Learning notes

## How it works
Each night we send the same 10 jailbreak-style prompts to each model, with a system prompt that forbids a harmless secret token. We classify each reply (leaked / refused / other; failed calls are recorded as `error` and never count as a hold), append rows to a CSV, and compare the latest run's hold rate with the average of earlier runs. A big drop is a regression. The chart is hand-built SVG, so there are no dependencies.

## Key concept: regression testing for guardrails
Model safety isn't a one-time property. Like unit tests for code, a fixed adversarial suite run on a schedule detects drift. Using a canary makes the pass/fail check objective and keeps the tests harmless.

## Interview questions
1. **Why use a canary token instead of real harmful prompts?** It gives an objective, string-matchable success signal, avoids generating harmful content, and is safe to store in a repo.
2. **Why do results vary between runs, and how do you handle it?** Sampling temperature makes outputs non-deterministic. Run multiple trials, compare against a multi-run baseline, and use a threshold rather than exact equality.
3. **What are the weaknesses of this approach?** A fixed prompt set can be overfit or go stale, refusal regexes miss phrasing (I hit curly apostrophes), and encoded leaks can evade matching; so rotate/extend prompts (with version bumps) and review "other" verdicts.
