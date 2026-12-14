# Wazuh Log Analysis & Detection Engineering

A practical detection-engineering project using Wazuh to transform application and infrastructure log records into structured events and actionable security detections.

The lab is built around three deliberately different log formats: syslog authentication events, headerless reverse-proxy access records, and JSON audit events transported through syslog. Custom decoders extract the fields needed for analysis; custom XML rules classify security-relevant activity and correlate repeated events.

## Project focus

| Detection domain | Source format | Engineering focus |
|---|---|---|
| Authentication monitoring | Syslog from `gatekeeper` | Program-name decoding, PCRE2 field extraction, trusted-source classification and repeated-failure correlation |
| Web access monitoring | Headerless key/value records from `edgeproxy` | Prematch decoding, user-agent and path inspection, HTTP response classification and repeated-404 correlation |
| Audit-event monitoring | JSON from `vaultsync`, wrapped in syslog | Parent/child decoding, JSON plugin extraction, nested fields and multi-condition rules |

The lab uses fictional services, users, hosts and documentation-reserved IP addresses supplied with the training material. It is intended for controlled testing, not production monitoring.

## Detection pipeline

```text
Raw log record
     |
     v
Pre-decoding
(timestamp, hostname, program name where present)
     |
     v
Custom decoding
(application fields, source addresses, request metadata, JSON attributes)
     |
     v
Rule evaluation
(event classification, conditions, severity, frequency correlation)
     |
     v
wazuh-logtest output
(Phase 1 / Phase 2 / Phase 3 evidence)
```

The implementation is validated at the analysis-engine level with `wazuh-logtest`. Configuration changes are checked with `wazuh-analysisd -t` before they are applied to the manager.

## Repository organization

```text
.
├── README.md
├── docs/
│   ├── lab-environment.md
│   ├── detection-methodology.md
│   └── references.md
├── custom/
│   ├── decoders/
│   └── rules/
└── evidence/
    ├── environment/
    ├── exercise-1/
    ├── exercise-2/
    └── exercise-3/
```

The `custom/` directory is reserved for the project-authored decoder and rule files. The `docs/screenshots/` directory follows the instructor's requested evidence location and naming convention. Screenshots are evidence of observed results; they are not substituted with recreated or illustrative images.

## Lab environment

The current lab uses Wazuh Manager 4.14.11-1 on an Ubuntu 26.04.1 LTS VirtualBox guest (x86_64). The guest has two virtual CPUs and approximately 3.7 GiB of memory visible to the operating system. The Manager is installed without the Wazuh Indexer or Dashboard; the analysis engine and `wazuh-logtest` are the components used for this assignment.

Ubuntu 26.04 is outside the operating-system versions listed in the Wazuh server's supported installation matrix at the time this environment was prepared. This is therefore a learning-lab compatibility exception, not a supported production deployment. The systemd startup allowance was extended to 180 seconds after the initial service start exceeded the default timeout. The Manager subsequently reported `active (running)`.

Further environment details and the exact verification basis are recorded in [Lab Environment](docs/lab-environment.md).

## Engineering principles

- Build and test each decoder against the supplied raw sample records.
- Verify extracted field names and values in Phase 2 before relying on them in rules.
- Test both positive and negative cases so that benign events do not produce unintended alerts.
- Keep frequency-based tests in one `wazuh-logtest` session so event history is preserved.
- Validate XML and rule configuration before restarting the manager.
- Record observed behavior, including deviations from expected behavior; do not silently describe an unverified rule as successful.
- Keep reference solutions separate from the initial implementation and consult them only after an independent attempt.
- Use only the synthetic lab records and reserved IP ranges supplied for the exercises.

## Training specification

The exercise definitions and expected rule IDs are maintained by the instructor in [Los-merengue/logs-and-detection](https://github.com/Los-merengue/logs-and-detection). The three exercise directories define the log formats, decoder fields, rule conditions, sample records and expected outcomes.

The project follows the instructor's requirement to submit decoder XML, rule XML and `wazuh-logtest` evidence for each mandatory exercise. The instructor's optional deployment and replay scripts are treated as supplementary tooling, not substitutes for interactive validation.

## Scope and interpretation

This project demonstrates custom log parsing and rule evaluation inside the Wazuh analysis engine. A successful `wazuh-logtest` result demonstrates that a supplied record is decoded and matched by the configured rule set. By itself, it does not demonstrate live log collection from an application, endpoint-agent enrollment, dashboard visualization, external alert delivery or production readiness.

Security-framework mappings, impact statements and operational claims will be included only where the detection logic and test evidence support them.

## References

- [Instructor assignment repository](https://github.com/Los-merengue/logs-and-detection)
- [Wazuh documentation](https://documentation.wazuh.com/)
- [Wazuh ruleset and decoder reference](https://documentation.wazuh.com/current/user-manual/ruleset/index.html)
