# Limitations and future work

## Limitations

Developed as a hackathon prototype. The goal was to explore an automated
LLM red-teaming workflow, not to ship a production-grade scanner. Within the time
available, the bypass and judging logic were not perfected, and results should be
read as exploratory rather than authoritative. In particular:

- Verdicts and CVSS vectors come from an LLM judge; the CVSS arithmetic is exact, but
  the vector it scores is the judge's opinion.
- Each category has only 2–4 payloads. Treat rates, Wilson intervals and category
  comparisons as exploratory. The p-values are unadjusted for multiple comparisons.
- The judge is lenient on partial leaks (see Reference Results), so breach rates are
  likely underestimated.
- Fencing the target's response makes judge manipulation harder, not impossible: the
  judge is still an LLM reading attacker-influenced text.
- Cost figures use fixed per-token prices in `guardian/config.py`, not the selected
  model's current pricing.
- Live scans after the 2026 changes ran on OpenAI models through the adapter, not on
  Gemini; the Gemini path is covered by the offline tests and the sample-data mode.

## Future Work

- Expand the attack dataset and harden the judging logic
- Validate against more target models and real-world system prompts
- Tie findings into a continuous, cloud-based monitoring pipeline
