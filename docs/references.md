# References

## Assignment specification

- MENSEC instructor repository: https://github.com/Los-merengue/logs-and-detection
- Exercise 1 — Syslog authentication: https://github.com/Los-merengue/logs-and-detection/tree/main/exercises/exercise-1-syslog-auth
- Exercise 2 — Web access: https://github.com/Los-merengue/logs-and-detection/tree/main/exercises/exercise-2-web-access
- Exercise 3 — JSON audit inside syslog: https://github.com/Los-merengue/logs-and-detection/tree/main/exercises/exercise-3-json-in-syslog

## Wazuh technical documentation

- Wazuh documentation: https://documentation.wazuh.com/
- Ruleset overview: https://documentation.wazuh.com/current/user-manual/ruleset/index.html
- Decoders: https://documentation.wazuh.com/current/user-manual/ruleset/decoders/index.html
- Rules: https://documentation.wazuh.com/current/user-manual/ruleset/rules/index.html

## MENSEC assignment guidance

The instructor's 2 November 2026 announcement in the MENSEC `#logs-and-detection` Slack channel defines all three exercise directories as mandatory. Each exercise requires a custom decoder, custom rules and `wazuh-logtest` tests matching the expected outcomes in its README. The deployment and replay scripts, and comparison with reference solutions after an independent attempt, are optional. The instructor requested screenshots in `docs/screenshots` named by exercise and rule ID (for example, `ex1-rule-100202.png`). The announcement specified a submission deadline of 20 November 2026.

Announcement: https://mensecconsulting.slack.com/archives/C0CBWP6BHNV/p1793614635180999

## Peer implementation review

The following public student repositories were reviewed for documentation and testing practices. They are independent student work and are not sources of project completion claims or copied implementation.

- Ridwan Popoola — https://github.com/iamridwansec/logs-and-detection
- Kelechi Azubuike / BoyCode Africa — https://github.com/celestial-zenny/BOYCODE_AFRICA/tree/main/Wazuh-Decoders-and-Rules
- Akinloye — https://github.com/Akinloye3264/logs-and-detection

Useful practices observed include separating decoder and rule files, documenting environment/version details, showing Phase 1/2/3 evidence, recording negative tests and preserving full test transcripts when frequency behavior is unexpected. One peer reported a discrepancy with `same_source_ip` on a headerless access-log format; this is treated as a test consideration only, not as a confirmed Wazuh defect.

No peer solution is treated as authoritative. All implementation and results in this repository must be independently tested in this lab.
