# Exercise 3 — Vaultsync JSON audit detection

## Scope

This exercise validates Wazuh decoding and rule evaluation for JSON audit records carried inside syslog messages from the fictional `vaultsync` service. The test set covers successful production-secret access, denied secret access, a sensitive audit-policy change, and a benign baseline event that was confirmed not to generate an alert.

The parent decoder identifies the `vaultsync` program. Its child decoder invokes the JSON decoder after the parent match, exposing nested actor attributes and event fields for rule evaluation.

## Decoder validation

The observed `wazuh-logtest` output confirmed extraction of the following fields from the JSON payload:

- `actor.name`
- `actor.type`
- `event`
- `outcome`
- `resource`
- `source_ip`

The host, timestamp and program name were also identified during pre-decoding.

The decoder configuration was validated with `wazuh-analysisd -t`; the final test returned the analysis-engine rule-tree information without an XML parsing or rule-loading error.

## Detection: successful production-secret access

A human actor named `alice` successfully read `prod/database/password` from source address `10.10.10.25`.

The event decoded successfully and matched **Rule 100401, Level 8**. The logtest output displayed `Alert to be generated.`

**Observed result:** PASS.

### Evidence — successful secret access

![Vaultsync successful production-secret access: Rule 100401, Level 8](../images/exercise-3/vaultsync-successful-secret-access.png)

## Detection: denied secret access

A human actor named `bob` attempted to read `prod/payments/api-key` from source address `10.10.10.30`; the event outcome was `denied`.

The event decoded successfully and matched **Rule 100402, Level 10**. The logtest output displayed `Alert to be generated.`

**Observed result:** PASS.

### Evidence — denied secret access

![Vaultsync denied secret access: Rule 100402, Level 10](../images/exercise-3/vaultsync-denied-secret-access.png)

## Detection: audit-policy modification

A human actor named `admin` generated an `audit.disable` event against `audit/system` from source address `10.10.10.50`; the event outcome was `success`.

The event decoded successfully and matched **Rule 100403, Level 12**. The rule description identified a critical audit or policy modification, and the logtest output displayed `Alert to be generated.` The rule's mail field was `True`.

**Observed result:** PASS.

### Evidence — audit-policy modification

![Vaultsync audit disable event: Rule 100403, Level 12](../images/exercise-3/vaultsync-audit-disable-detection.png)

## Benign baseline: routine secret listing

A human actor named `alice` generated a successful `secret.list` event for `prod/database` from source address `10.10.10.25`.

The event decoded successfully and matched **Rule 100400, Level 0**, described as a general Vaultsync audit event. The rule's mail field was `False`; no alert was generated.

**Observed result:** PASS. The baseline event did not trigger a security alert.

### Evidence — benign baseline

![Vaultsync benign secret listing: Rule 100400, Level 0, no alert](../images/exercise-3/vaultsync-benign-baseline.png)

## Validation boundaries

These results demonstrate JSON field extraction and rule matching in `wazuh-logtest`. They do not establish live log collection, endpoint-agent ingestion, dashboard visualization, external alert delivery or production readiness.

## Test status

All four documented test cases passed in `wazuh-logtest`:

| Test case | Rule | Level | Expected alert behavior | Observed result |
|---|---:|---:|---|---|
| Successful production-secret read | 100401 | 8 | Alert generated | PASS |
| Denied secret read | 100402 | 10 | Alert generated | PASS |
| Audit disable / policy modification | 100403 | 12 | Alert generated | PASS |
| Benign secret listing | 100400 | 0 | No alert | PASS |

The exercise's decoder configuration and the four rule outcomes are validated in the recorded logtest session. This completion statement is limited to the tested records and does not imply live ingestion or production deployment.

## Preserved configuration files and Wazuh analysis test

The Vaultsync decoder and custom audit rules displayed in the Ubuntu lab have been preserved in the repository:

- [Vaultsync decoder](../configs/exercise-3/vaultsync_decoder.xml)
- [Vaultsync rules](../configs/exercise-3/vaultsync_rules.xml)

On 17 December 2026, the Wazuh analysis configuration test was run after the Vaultsync configuration was present in the lab:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
```

The command returned to the shell without a decoder or rule configuration error. The visible output was an informational rule-tree memory-threshold message. This records the observed Wazuh-native configuration test result; it does not claim live event ingestion or external alert delivery.
