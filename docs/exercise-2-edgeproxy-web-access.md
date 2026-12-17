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

The child rules depend on the parent classification and the fields extracted by the Edgeproxy decoder. Rule `100304` is configured as a frequency-based correlation rule for repeated HTTP 404 responses from the same source IP.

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

## Sensitive-path detection validation — rule 100302

A benign-looking browser request to the sensitive `/admin` path was submitted to `wazuh-logtest`:

```text
2026-11-02T09:33:10Z edgeproxy src=198.51.100.25 method=GET uri=/admin status=200 bytes=512 ua="Mozilla/5.0"
```

Phase 1 identified the headerless Edgeproxy event. Phase 2 extracted the expected fields, including source IP `198.51.100.25`, method `GET`, request path `/admin`, status code `200`, bytes sent `512` and user agent `Mozilla/5.0`. Phase 3 matched custom rule `100302` at level `6`, with the description `Edgeproxy: request to a sensitive web resource.` The output stated `Alert to be generated.`

| Validation element | Observed result |
|---|---|
| Decoder | `edgeproxy` |
| Request path | `/admin` |
| Source IP | `198.51.100.25` |
| HTTP method | `GET` |
| HTTP status | `200` |
| User agent | `Mozilla/5.0` |
| Matched rule | `100302` |
| Alert level | `6` |
| Logtest result | Alert to be generated |

![Wazuh logtest output showing Edgeproxy sensitive-path request to /admin matching rule 100302 at level 6](../images/exercise-2/edgeproxy-sensitive-path-rule-100302.png)

*Figure 2. Original Wazuh 4.14.11 logtest capture showing Phase 2 extraction of the /admin request and Phase 3 match of sensitive-path rule 100302 at level 6.*

This observed match demonstrates that the configured sensitive-path rule detects the tested `/admin` request even though the HTTP response status is 200. It is a rule match against a supplied test record, not evidence of live proxy monitoring.

## Individual HTTP 404 detection validation — rule 100303

The following simulated Edgeproxy record was submitted to `wazuh-logtest`:

```text
2026-11-02T09:33:00Z edgeproxy src=198.51.100.25 method=GET uri=/missing-1 status=404 bytes=128 ua="Mozilla/5.0"
```

Phase 1 completed pre-decoding. Phase 2 selected the `edgeproxy` decoder and extracted the request metadata. Phase 3 matched custom rule `100303` at level `4`, with the description `Edgeproxy: HTTP 404 response.` The logtest output stated `Alert to be generated.`

| Validation element | Observed result |
|---|---|
| Decoder | `edgeproxy` |
| Request path | `/missing-1` |
| Source IP | `198.51.100.25` |
| HTTP method | `GET` |
| HTTP status | `404` |
| Bytes sent | `128` |
| User agent | `Mozilla/5.0` |
| Matched rule | `100303` |
| Alert level | `4` |
| Logtest result | Alert to be generated |

![Wazuh logtest output showing an individual Edgeproxy HTTP 404 response matching rule 100303 at level 4](../images/exercise-2/edgeproxy-individual-http-404-rule-100303.png)

*Figure 3. Original Wazuh 4.14.11 logtest capture showing Phase 2 extraction of the /missing-1 request and Phase 3 match of HTTP 404 rule 100303 at level 4.*

This confirms the individual-404 detection rule against the supplied test record in `wazuh-logtest`. It does not establish repeated-event correlation, live proxy log collection or external alert delivery.

## Repeated HTTP 404 correlation validation — rule 100304

A sequence of repeated HTTP 404 records from the same source address was submitted in one `wazuh-logtest` session. The records used source IP `198.51.100.25`, HTTP method `GET`, status code `404` and the browser user agent `Mozilla/5.0`. The request paths advanced through the missing-resource test sequence.

On the eighth matching event, Phase 3 matched correlation rule `100304` at level `10`. The output identified the rule description as `Edgeproxy: repeated HTTP 404 responses from the same source IP.` and showed `frequency: '8'`, `firedtimes: '1'` and `Alert to be generated.`

| Validation element | Observed result |
|---|---|
| Decoder | `edgeproxy` |
| Source IP | `198.51.100.25` |
| HTTP method | `GET` |
| HTTP status | `404` |
| Correlation threshold | 8 matching events |
| Configured time window | 60 seconds |
| Matched rule | `100304` |
| Alert level | `10` |
| Observed frequency | `8` |
| Rule firing count in this test | `1` |
| Logtest result | Alert to be generated |

![Wazuh logtest output showing the repeated HTTP 404 correlation rule 100304 firing at level 10 after eight matching events](../images/exercise-2/edgeproxy-repeated-404-correlation-rule-100304.png)

*Figure 4. Original Wazuh 4.14.11 logtest capture showing the repeated-404 correlation rule 100304 matching at level 10 with a frequency of eight.*

This validates the configured repeated-404 correlation behavior in `wazuh-logtest` for the supplied sequence. It demonstrates rule correlation against test records; it does not establish live proxy log collection, dashboard visualization or external alert delivery.

## Instructor-provided forced-browsing validation — rule 100304

The correlation rule was additionally tested against the exact ten records supplied in the instructor's `forcedbrowse-logs.txt`, pasted in order within one `wazuh-logtest` session. All ten records used source IP `203.0.113.99`, method `GET`, status `404`, 162 bytes and user agent `Mozilla/5.0`, with timestamps spanning ten seconds and paths `/probe01` through `/probe10`.

The screenshot captures the eighth record (`/probe08`) and shows Phase 2 decoding the expected Edgeproxy fields. Phase 3 matched rule `100304` at level `10`, with `frequency: '8'`, `firedtimes: '1'` and the message `Alert to be generated.` The next record shown (`/probe09`) matched the individual-404 rule `100303` at level `4`, confirming the per-event 404 classification after the correlation event.

| Validation element | Observed result |
|---|---|
| Instructor source file | `forcedbrowse-logs.txt` |
| Source IP | `203.0.113.99` |
| Sequence | `/probe01` through `/probe10` |
| Matching response status | `404` |
| Time span of supplied records | 10 seconds |
| Eighth event | `/probe08` |
| Eighth-event rule | `100304` |
| Eighth-event level | `10` |
| Observed frequency | `8` |
| Rule firing count shown | `1` |
| Ninth event | `/probe09` |
| Ninth-event rule | `100303`, level `4` |

![Wazuh logtest output showing instructor-provided forced-browsing event eight matching rule 100304 at level 10, followed by event nine matching rule 100303](../images/exercise-2/edgeproxy-instructor-forced-browsing-rule-100304.png)

*Figure 5. Original Wazuh 4.14.11 logtest capture from the instructor-provided forced-browsing sequence. The eighth event from 203.0.113.99 triggers rule 100304 at level 10; the ninth event is classified by rule 100303 at level 4.*

This is a successful correlation test against the instructor's exact supplied records. It confirms the configured threshold is reached on the eighth matching 404 in the same-source-IP sequence. The evidence is from `wazuh-logtest`; it does not establish live proxy log collection, dashboard visualization or external alert delivery.

## Recorded outcome

The captured tests establish successful Edgeproxy field extraction and four custom detections: scanner-user-agent rule `100301` at level 7, sensitive-path rule `100302` at level 6, individual HTTP 404 rule `100303` at level 4 and repeated-404 correlation rule `100304` at level 10. The correlation rule was observed matching on the eighth event in two same-source-IP test sequences: the earlier test from `198.51.100.25` and the instructor-provided forced-browsing sequence from `203.0.113.99`.

## Evidence and reporting standard

The screenshots embedded above are original practical evidence stored under `images/exercise-2/`. They document scanner detection (`edgeproxy-scanner-detection-rule-100301.png`), sensitive-path detection (`edgeproxy-sensitive-path-rule-100302.png`), individual HTTP 404 detection (`edgeproxy-individual-http-404-rule-100303.png`), repeated-404 correlation using the earlier test sequence (`edgeproxy-repeated-404-correlation-rule-100304.png`) and the instructor-provided forced-browsing sequence (`edgeproxy-instructor-forced-browsing-rule-100304.png`). Each result is reported against the corresponding observed Wazuh logtest output.

## Source

Exercise specification and supplied records: [Instructor — Wazuh log analysis and detection exercises](https://github.com/Los-merengue/logs-and-detection).

## Preserved configuration files and Wazuh analysis test

The Edgeproxy decoder and custom detection rules shown in the Ubuntu lab have been preserved in the repository:

- [Edgeproxy decoder](../configs/exercise-2/edgeproxy_decoder.xml)
- [Edgeproxy rules](../configs/exercise-2/edgeproxy_rules.xml)

On 17 December 2026, after the Edgeproxy configuration was present in the Wazuh lab, the Wazuh analysis configuration test was run:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
```

The command returned to the shell without a decoder or rule configuration error. The visible output was an informational rule-tree memory-threshold message. This records the observed Wazuh-native configuration test result; it does not claim live event ingestion or alert delivery.
