# Wazuh Detection Rules

## Overview

Custom Wazuh rules identify and classify security events collected from SafeLine WAF. The integration uses the built-in Wazuh JSON decoder to process normalized events.

Rule file: [safeline_rules.xml](../wazuh/safeline_rules.xml)

## Detection Rules

| Rule ID | Level | Detection | Matching Condition |
|---|---|---|---|
| 100500 | 3 | SafeLine Attack Event | `integration = safeline` |
| 100501 | 12 | SQL Injection | `module = m_sqli` |
| 100502 | 10 | Cross-Site Scripting | `module = m_xss` |
| 100504 | 8 | Web Attack Blocked | `action_name = blocked` |
| 100505 | 13 | OS Command Injection | `module = m_cmd_injection` |
| 100506 | 12 | File Inclusion | `module = m_file_include` |

## Detection Logic

Rule `100500` identifies incoming SafeLine security events and acts as the parent rule.

Child rules classify events based on the attack module or WAF action. Attack-specific rules provide more detailed alerts, while the generic blocked-event rule provides visibility into blocked activity.

## Key Event Fields

| Field | Description |
|---|---|
| `integration` | Integration identifier |
| `event_id` | Unique SafeLine event identifier |
| `attack_name` | Normalized attack type |
| `action_name` | Allowed or blocked |
| `src_ip` | Source IP address |
| `host` | Targeted website |
| `module` | SafeLine detection module |
| `decoded_url_path` | Decoded request path |
| `timestamp` | Original event time in UTC |
| `collected_at` | Collector processing time in UTC |

## Alert Investigation

When investigating a SafeLine alert, review the attack type, source IP address, targeted website, request path, and WAF action.

An allowed event does not necessarily indicate successful exploitation. Similarly, a blocked event does not establish that the targeted application is free of vulnerabilities.

Rule severity levels are assigned for this lab and can be adjusted according to organizational requirements.

## Rule Testing

Use the Wazuh log testing utility on the manager:

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Example normalized events are available in:

[sample-normalized-events.jsonl](../samples/sample-normalized-events.jsonl)

The four attack-specific detections were validated in the original lab environment.

## Example Alert

![Wazuh SQL Injection Alert](../screenshots/sql-injection/wazuh-alert.png)

Additional detection results are available in [Attack Validation](attack-validation.md).

For installation instructions, see the [Installation Guide](installation-guide.md).