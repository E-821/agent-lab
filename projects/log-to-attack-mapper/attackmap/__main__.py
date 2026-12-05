"""attackmap: map log events to MITRE ATT&CK technique IDs with a local LLM (or --offline keyword rules).

IDs outside the technique catalog are dropped; unmapped events are listed for human review."""
import argparse, sys
from .core import load_catalog, load_logs, map_event, write_csv, ollama_chat, summarize, term_safe
from .offline import offline_llm


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="attackmap", description=__doc__)
    p.add_argument("logs")
    p.add_argument("--out", default="mapping.csv")
    p.add_argument("--catalog")
    p.add_argument("--min-conf", type=float, default=0.0)
    p.add_argument("--offline", action="store_true", help="keyword baseline, no LLM")
    a = p.parse_args(argv)
    try:
        cat, logs = load_catalog(a.catalog), load_logs(a.logs)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    llm = offline_llm if a.offline else ollama_chat
    results = []
    for i, ev in enumerate(logs, 1):
        r = map_event(ev, cat, llm)
        results.append(r)
        tags = ", ".join(f"{m.technique_id}({round(m.confidence, 2)})" for m in r.mappings) or ("ERROR " + r.error if r.error else "UNMAPPED")
        # event text and model output are untrusted: escape terminal control sequences
        print(term_safe(f"[{i:02d}] {tags}  <- {ev[:70]}"))
        if r.rejected:
            print(term_safe(f"     ! dropped IDs not in catalog: {r.rejected}"))
    write_csv(results, a.out, a.min_conf)
    c = summarize(results, a.min_conf)
    print(f"\n{c['mapped']}/{c['total']} events mapped; {c['unmapped']} unmapped (review these); "
          f"{c['errors']} errors -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
