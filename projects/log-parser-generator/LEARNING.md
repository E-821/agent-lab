# Learning notes: LLM log parser generator

## How it works
1. Split the log: first N lines are samples, the rest are held out.
2. Prompt the LLM for one regex with named groups. Extract it from the reply.
3. Safety-check it (compiles, non-empty, no nested quantifiers), test on samples; if some fail,
   send the failures back to the model and retry (up to `--rounds`).
4. Score the best regex on the held-out lines and list failures.

## Key security concept
**Treat LLM output as untrusted input, and validate generalisation.** Two risks: ReDoS (regexes like
`(a+)+$` take exponential time on crafted input, letting an attacker log a line that stalls your SIEM)
and overfitting (a parser that silently drops unmatched events creates a detection blind spot).

## Interview questions
1. **What is ReDoS and how does this tool mitigate it?** Backtracking engines can take exponential
   time for ambiguous nested quantifiers. We reject unbounded nested quantifiers, cap line length and run every
   match in a child process with a timeout (static checks are bypassable, e.g. `(?:a|a)+$`); production should also use a linear-time engine (RE2) or match timeouts.
2. **Why a held-out set?** Scoring on the samples the model saw only proves memorisation. Held-out
   coverage estimates how the parser behaves on unseen lines; failing examples show what's missing.
3. **Why feed failures back to the LLM?** It turns generation into a test-driven loop: concrete
   counter-examples are far more informative than "try again", usually converging in 1-3 rounds.
