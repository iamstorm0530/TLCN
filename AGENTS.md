# TLCN source workspace

- Keep the existing detection and transport logic unchanged unless the task explicitly requests a code change.
- Do not fabricate VM results or claim a full end-to-end test from local unit tests.
- Never commit credentials, private keys, TLS certificates, raw logs, collected datasets, review labels, trained models, service state, or generated result files.
- The three lab VM IP addresses are private and may be unreachable from Codex Cloud. Ask for lab access only when integration work truly requires it.
- Do not change ground-truth labels or delete original logs and experimental evidence.
- For source-only checks, run the monitor tests described in README.md. The final-gate script requires excluded pilot data.
- Report findings and test limitations in Vietnamese.
