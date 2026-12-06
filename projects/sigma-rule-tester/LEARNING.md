# Learning notes: Sigma rule testing

## How it works
Sigma is a vendor-neutral YAML format for detection rules. A rule has named *selections* (field conditions) and a *condition* expression combining them. The harness parses each selection into matchers, parses the condition with a tiny recursive-descent parser (or < and < not < atom) into an AST, then evaluates that AST for every event. Rules with zero hits are reported as silent.

## Key security concept
Detection engineering needs testing like software does. A rule that never fires is either correct-but-untested or broken (wrong field name, wrong log source). Pairing each rule with positive samples (should fire) and negatives (should not) catches regressions and noisy rules before production.

## Interview questions
1. **What is Sigma and why use it?** A generic rule format that can be converted to SIEM-specific queries (Splunk, Elastic, etc.), so detections are portable and version-controllable.
2. **How do you know a detection rule works?** Run it against replayed attack samples (true positives) and benign data (false-positive check); track rules that never fire and treat that as a failing test.
3. **Why might a valid-looking Sigma rule never match?** Field names differ from the log schema (needs mapping/pipeline), case or path-separator differences, wrong logsource, or an unsupported modifier being ignored. This tool fails loudly on unsupported modifiers.
