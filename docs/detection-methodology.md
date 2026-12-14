# Detection Engineering Methodology

## Log-processing model

Each exercise follows the Wazuh analysis pipeline:

1. **Pre-decoding** identifies syslog header information when available, including timestamp, hostname and program name.
2. **Decoding** extracts application-specific fields from the message body. The project uses parent/child decoders, PCRE2 expressions, prematch logic and the JSON decoder plugin as appropriate to each format.
3. **Rule evaluation** applies conditions to decoded fields and correlates repeated events where the exercise requires frequency-based detection.

The three phases are inspected separately in `wazuh-logtest`. A rule match is not considered validated merely because a decoder loaded or a configuration file was written.

## Exercise-specific engineering concerns

### Authentication events

The `gatekeeper` format includes a syslog program name and an application message containing result, authentication type, username, source IP, source port and method. The rule set distinguishes a successful authentication from the trusted jump host, a successful authentication from another source, a failed authentication and repeated failures from one source address.

The frequency test must remain in one interactive `wazuh-logtest` session. The source-IP correlation behavior must be observed in the actual manager rather than inferred from the XML alone.

### Reverse-proxy access events

The `edgeproxy` format has no syslog header. Decoder selection therefore relies on a prematch over the application record. The field extraction must preserve the complete request path and remove the surrounding quotation marks from the user-agent value.

The rule set distinguishes benign traffic, known scanner user agents, sensitive-path requests, an individual 404 response and repeated 404 responses. The frequency test must use one logtest session. Per-source correlation is a specific validation point because headerless records may behave differently from syslog records in some environments; any deviation must be documented as an observed result, not generalized into an unverified product defect.

### JSON audit events

The `vaultsync` records carry JSON after a syslog header. The decoder chain must begin JSON parsing at the opening brace after the parent decoder. Nested actor attributes are expected to be available as dotted fields, and the rules combine event type, actor type, resource prefix and outcome where required.

The service-account read, human production-secret read, denied read and audit/policy control-change cases must be tested separately.

## Validation discipline

- Check the exact decoded field names and values in Phase 2.
- Check the final rule ID, level and description in Phase 3.
- Include benign events and single-event negative cases.
- For frequency rules, preserve the event sequence in one session and verify the exact threshold boundary.
- Run `sudo /var/ossec/bin/wazuh-analysisd -t` before applying configuration changes.
- Preserve the raw observed output when a test differs from the expected result.
- Do not claim live ingestion or dashboard alerting from `wazuh-logtest` evidence alone.

## Evidence standard

Screenshots should show the terminal command or logtest prompt, the relevant input record, and the corresponding Phase 1–3 output. Capture only meaningful practical results: successful decoding, intended rule match, negative/benign behavior, frequency threshold behavior, configuration validation and service state where relevant. Avoid routine navigation and duplicate status captures.
