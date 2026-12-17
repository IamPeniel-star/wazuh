# Exercise 2 — Edgeproxy Web Access Detection

## Detection context

This exercise uses headerless key/value access records from the fictional `edgeproxy` reverse proxy. The objective is to decode the request metadata and classify web activity with custom Wazuh rules. The rule set covers a baseline web-access event, known scanner user agents, sensitive-path requests, individual HTTP 404 responses and repeated 404 responses.

The examples use documentation-reserved IP addresses and simulated lab traffic. They are training data, not evidence of activity against a real service.

## Event structure and decoder output

The Edgeproxy records do not contain a conventional syslog header. The custom decoder therefore identifies the application record using a prematch and extracts the key/value fields from the message.

The scanner test record used for the successful validation was:

```text
2026-11-02T09:32:10Z edgeproxy src=198.51.100.25 method=GET uri=/search status=200 bytes=1024 ua="sqlmap/1.8"
```

Wazuh Phase 2 extracted the following fields:

| Decoded field | Observed value |
|---|---|
| `name` | `edgeproxy` |
| `srcip` | `198.51.100.25` |
| `http_method` | `GET` |
| `request_path` | `/search` |
| `status_code` | `200` |
| `bytes_sent` | `1024` |
| `user_agent` | `sqlmap/1.8` |

This confirms that the user-agent value is extracted without its surrounding quotation marks and retains the version suffix.

## Detection logic

The configured Edgeproxy rule hierarchy uses these IDs:

| Rule ID | Level | Purpose |
|---|---:|---|
| `100300` | 0 | Parent classification for decoded Edgeproxy web-access events |
| `100301` | 7 | Detect known vulnerability-scanner user agents |
| `100302` | 6 | Detect requests to sensitive web paths |
| `100303` | 4 | Detect an individual HTTP 404 response |
| `100304` | 10 | Detect repeated HTTP 404 responses from the same source IP (frequency 8 within 60 seconds) |

The child rules depend on the parent classification and the fields extracted by the Edgeproxy decoder. The repeated-404 rule additionally depends on event-frequency state; its threshold must be tested in one continuous `wazuh-logtest` session.

## Decoder and parent-rule validation

The scanner test record was decoded successfully. Phase 2 exposed the expected Edgeproxy fields, including `user_agent: 'sqlmap/1.8'`. Before the scanner-rule correction, Phase 3 matched only parent rule `100300` at level 0. This established that decoder selection and field extraction were working while the scanner-specific child rule was not yet matching.

## Scanner detection validation — rule 100301

The scanner rule's user-agent expression initially contained the misspelled token `splmap`. The test record contained `sqlmap/1.8`, so the scanner signature did not match even though the decoder had extracted the field correctly. The expression was corrected to recognize `sqlmap` alongside the other configured scanner signatures (`nikto`, `nmap` and `masscan`).

After the correction, the same test record was submitted to `wazuh-logtest`. Phase 2 again extracted `user_agent: 'sqlmap/1.8'`. Phase 3 then matched rule `100301` at level 7:

| Validation element | Observed result |
|---|---|
| Decoder | `edgeproxy` |
| User agent | `sqlmap/1.8` |
| Source IP | `198.51.100.25` |
| Request | `GET /search` |
| HTTP status | `200` |
| Matched rule | `100301` |
| Alert level | `7` |
| Rule description | Edgeproxy: Known web vulnerabilities scanner detected. |
| Logtest result | Alert to be generated |

![Wazuh logtest output showing sqlmap/1.8 decoded and matched by Edgeproxy rule 100301 at level 7](../images/exercise-2/edgeproxy-scanner-detection-rule-100301.png)

*Figure 1. Original Wazuh 4.14.11 logtest capture showing Phase 2 extraction of the sqlmap user agent and Phase 3 match of scanner-detection rule 100301 at level 7.*

This is an observed rule match in `wazuh-logtest`. It demonstrates that the supplied record is decoded and classified by the scanner rule. It does not, by itself, demonstrate live proxy log collection, dashboard visualization or external alert delivery.

## Remaining validation

The following cases are configured but are not yet documented as successfully tested in this report:

| Test case | Rule | Status |
|---|---|---|
| Scanner user-agent detection | `100301` | **Verified** |
| Sensitive-path request | `100302` | Pending evidence |
| Individual HTTP 404 response | `100303` | Pending evidence |
| Repeated HTTP 404 responses | `100304` | Pending evidence |
| Benign web-access baseline | `100300` | Parent match observed; dedicated benign-case evidence pending |
| Final configuration validation | — | Recheck after all rule tests |

For rule `100304`, submit the full sequence in one `wazuh-logtest` session and record the actual event at which the frequency threshold is reached. Do not infer a successful correlation match from the XML configuration alone.

## Evidence and reporting standard

The screenshot embedded above is the original practical evidence uploaded to `images/exercise-2/edgeproxy-scanner-detection-rule-100301.png`. The report distinguishes decoder output, parent-rule classification and the scanner-specific alert so that each claim is tied to the observed Wazuh output.

## Source

Exercise specification and supplied records: [Instructor — Wazuh log analysis and detection exercises](https://github.com/Los-merengue/logs-and-detection).
