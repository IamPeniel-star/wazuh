# Wazuh Log Analysis & Detection Engineering

A practical detection-engineering project that uses Wazuh to parse application logs, extract structured event data and apply custom rules to identify security-relevant activity.

The project implements three log-analysis scenarios supplied for the training lab:

| Scenario | Log source | Detection focus |
|---|---|---|
| Authentication | Syslog — `gatekeeper` | Trusted and untrusted successful logins, failed authentication and repeated failures |
| Web access | Headerless key/value records — `edgeproxy` | Scanner user agents, sensitive paths, HTTP 404 responses and repeated 404 activity |
| Audit events | JSON carried in syslog — `vaultsync` | Successful and denied secret access, audit-policy changes and benign baseline validation |

All services, users, hosts and example IP addresses are fictional or documentation-reserved training data. The lab is for controlled learning and validation.

## Analysis workflow

```text
Raw log record
     |
     v
Wazuh pre-decoding
     |
     v
Custom decoder
     |
     v
Decoded event fields
     |
     v
Custom detection rules
     |
     v
wazuh-logtest: Phase 1, Phase 2 and Phase 3
```

Decoder development focuses on accurate field extraction. Rule development uses those fields to classify events and, where required, correlate repeated activity over a defined time window. Positive and negative cases are tested to assess both detection and unintended alerting.

## Project structure

```text
.
├── README.md
├── configs/
│   ├── exercise-1/
│   │   ├── gatekeeper_decoder.xml
│   │   └── gatekeeper_rules.xml
│   └── exercise-2/
│       ├── edgeproxy_decoder.xml
│       └── edgeproxy_rules.xml
├── docs/
│   ├── lab-environment.md
│   ├── detection-methodology.md
│   ├── exercise-1-syslog-auth.md
│   ├── exercise-2-edgeproxy-web-access.md
│   └── exercise-3-vaultsync-json-audit.md
└── images/
    ├── exercise-1/
    ├── exercise-2/
    │   ├── edgeproxy-scanner-detection-rule-100301.png
    │   ├── edgeproxy-sensitive-path-rule-100302.png
    │   ├── edgeproxy-individual-http-404-rule-100303.png
    │   ├── edgeproxy-repeated-404-correlation-rule-100304.png
    │   └── edgeproxy-instructor-forced-browsing-rule-100304.png
    └── exercise-3/
        ├── vaultsync-successful-secret-access.png
        ├── vaultsync-denied-secret-access.png
        ├── vaultsync-audit-disable-detection.png
        └── vaultsync-benign-baseline.png
```

The repository tracks the project overview, environment and methodology reports, exercise reports, preserved Wazuh configurations, and original practical screenshots. The Gatekeeper decoder and rules are stored under `configs/exercise-1/`; the Edgeproxy decoder and rules are stored under `configs/exercise-2/`. Technical reports are maintained under `docs/`; evidence images are stored under `images/` and embedded inline in the relevant reports. The Vaultsync configuration files will be added when their exact lab versions have been retrieved and checked.

## Lab platform

The current environment uses Wazuh Manager 4.14.11-1 on an Ubuntu 26.04.1 LTS VirtualBox guest (x86_64), with two virtual CPUs and approximately 3.7 GiB of guest-visible memory. The Manager is installed without the Wazuh Indexer or Dashboard; validation is performed with the Wazuh analysis engine and `wazuh-logtest`.

Ubuntu 26.04 is not listed in the Wazuh server installation support matrix used when this lab was prepared. This environment is therefore documented as a learning-lab compatibility configuration, not a vendor-supported production deployment. The Manager's systemd startup allowance was increased to 180 seconds after its initial startup exceeded the default timeout. The service subsequently reported `active (running)`.

See [Lab Environment](docs/lab-environment.md) for installation and configuration details.

## Validation and scope

The project validates decoder output and rule matching through `wazuh-logtest`. Configuration syntax is checked with `wazuh-analysisd -t` before manager configuration is applied.

A successful logtest demonstrates that a supplied record is parsed and matched by the tested rule set. It does not, by itself, demonstrate live log collection, endpoint-agent enrollment, dashboard visualization, external alert delivery or production readiness.

Exercise reports record the actual observed fields, rule IDs, levels and test outcomes. Expected behavior is not described as achieved until supported by captured lab output.

## Technical documentation

- [Lab environment](docs/lab-environment.md)
- [Detection methodology](docs/detection-methodology.md)
- [Exercise 1 — Syslog authentication](docs/exercise-1-syslog-auth.md)
- [Exercise 2 — Edgeproxy web access detection](docs/exercise-2-edgeproxy-web-access.md)
- [Exercise 3 — Vaultsync JSON audit detection](docs/exercise-3-vaultsync-json-audit.md)

Training specification: [Instructor's Wazuh log analysis and detection exercises](https://github.com/Los-merengue/logs-and-detection).
