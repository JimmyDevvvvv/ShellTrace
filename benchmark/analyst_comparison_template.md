# ShellTrace LLM triage vs. analyst read

Fill one of these per sample to measure the LLM triage quality against a human.
The grounding checker (`python3 -m engine.triage trace.json --check answer.txt`)
verifies the model only cited steps that exist and techniques the trace found;
this template captures whether the *narrative* matches an analyst's read.

| sample | analyst verdict (1 line) | LLM verdict (1 line) | agree? | LLM missed | LLM invented | grounding check |
|---|---|---|---|---|---|---|
| encoded_seh.bin | XOR-decoded calc runner, anti-VM (CPUID) + timing (RDTSC) gated | | | | | pass/fail |
| stager_reverse_tcp_nx.bin | reverse-TCP stager, pulls & runs a second stage | | | | | pass/fail |
| keyed_host.bin | environment-keyed (hostname hash) guardrail, dormant off-target | | | | | pass/fail |

Scoring: agreement on the top-line behaviour, count of real behaviours the LLM
missed, count of behaviours it asserted that the facts don't support (should be
0 — the grounding checker enforces citations). Note: the live `--call` path was
not exercised in the build environment (no model access); run it with
`ANTHROPIC_API_KEY` set and paste the output here.
