# Detection Engineering Methodology

## Log-processing model

The project uses the Wazuh analysis pipeline to interpret application logs:

1. **Pre-decoding** identifies syslog header information when present, including timestamp, hostname and program name.
2. **Decoding** extracts application-specific fields from the message body. The exercises use parent/child decoders, PCRE2 expressions, prematch logic and the JSON decoder plugin.
3. **Rule evaluation** classifies decoded events and, for the Gatekeeper and Edgeproxy scenarios, evaluates frequency-based event correlation.

The three processing phases are examined through `wazuh-logtest`. Configuration syntax and rule loading are checked with `wazuh-analysisd -t`. These checks establish configuration validity and test-record behavior; they do not establish live log collection or production deployment.

## Exercise-specific implementation

### Authentication events — Gatekeeper

The `gatekeeper` format uses a syslog program name and an application message containing result, authentication type, username, source IP, source port and method. The custom decoder extracts these application fields.

The rule set distinguishes trusted successful authentication, successful authentication from another source, individual failed authentication and repeated failures from one source address. The Exercise 1 report records the observed matches for rules `100201`, `100202`, `100203` and the fifth-event correlation match `100204`.

### Reverse-proxy access events — Edgeproxy

The `edgeproxy` format has no syslog header. Decoder selection uses a prematch over the application record. The child decoder extracts the source IP, HTTP method, request path, status code, bytes sent and user-agent value.

The scanner rule `100301` (level 7) was verified with a `sqlmap/1.8` user-agent record. The initial mismatch was traced to a misspelled `splmap` token in the rule expression; the expression was corrected to `sqlmap`, after which the supplied record matched rule `100301`. The Exercise 2 report documents this observed result. The repository evidence for this exercise currently demonstrates the scanner-rule match.

### JSON audit events — Vaultsync

The `vaultsync` records carry JSON after a syslog header. The decoder chain begins JSON parsing after the parent decoder match. Nested actor attributes are exposed as dotted fields, including `actor.name` and `actor.type`, alongside `event`, `outcome`, `resource` and `source_ip`.

The Exercise 3 report records four observed outcomes: successful production-secret access (rule `100401`, level 8), denied secret access (rule `100402`, level 10), audit-policy modification (rule `100403`, level 12), and benign secret listing (rule `100400`, level 0, without an alert).

## Validation evidence

The project reports decoder extraction, rule evaluation and configuration validation as distinct results. Exercise evidence includes the supplied event, the decoded fields shown in Phase 2, and the matched rule ID, level and description shown in Phase 3 where captured.

Frequency-based behavior is documented from event sequences processed within a single `wazuh-logtest` session. The Gatekeeper report records the fifth failed-authentication event reaching rule `100204` at level 10. The Edgeproxy rule `100304` is described in the configuration inventory, but its repeated-404 correlation behavior is not represented as a demonstrated result in the current exercise report.

## Evidence scope

Screenshots in the exercise reports are original captures stored under `images/`. They document the practical output represented by each caption. A successful `wazuh-logtest` match demonstrates parsing and rule evaluation for the supplied test record; it does not demonstrate live ingestion, endpoint-agent enrollment, dashboard visualization, external alert delivery or production readiness.
