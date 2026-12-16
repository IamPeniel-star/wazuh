# Exercise 3 — Vaultsync JSON audit detection

## Scope

This exercise validates Wazuh decoding and rule evaluation for JSON audit records carried inside syslog messages from the fictional `vaultsync` service. The test focuses on production-secret access, denied secret access, and high-impact audit or policy changes.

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

## Detection: successful production-secret access

A human actor named `alice` successfully read `prod/database/password` from source address `10.10.10.25`.

The event decoded successfully and matched **Rule 100401, Level 8**. The logtest output displayed `Alert to be generated.`

**Observed result:** PASS.

## Detection: denied secret access

A human actor named `bob` attempted to read `prod/payments/api-key` from source address `10.10.10.30`; the event outcome was `denied`.

The event decoded successfully and matched **Rule 100402, Level 10**. The logtest output displayed `Alert to be generated.`

**Observed result:** PASS.

### Evidence — denied secret access

The terminal capture for this test shows the input record, the decoded JSON fields, and the final Rule 100402 match in the same `wazuh-logtest` session.

> Evidence capture received in the project conversation on 16 December 2026. The original image asset still needs to be added to the repository before a Markdown image can be rendered here; no placeholder or fabricated image is used.

## Validation boundaries

These results demonstrate parsing and rule matching in `wazuh-logtest`. They do not establish live log collection, endpoint-agent ingestion, dashboard visualization, external alert delivery or production readiness.

## Test status

The successful production-secret access and denied secret-access cases are verified. The remaining Exercise 3 event classes must be tested before the exercise can be considered fully validated.
