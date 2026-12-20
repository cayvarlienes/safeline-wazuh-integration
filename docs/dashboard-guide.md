# Security Monitoring Dashboard

## Overview

The custom Wazuh dashboard provides centralized visibility into security events collected from SafeLine WAF.

It enables security analysts to monitor web attacks, WAF actions, alert severity, source IP addresses, and targeted websites.

![Dashboard Overview](../screenshots/dashboard/dashboard-overview.png)

## Dashboard Panels

| Panel | Purpose |
|---|---|
| Total Alerts | Total SafeLine alerts |
| Blocked Attacks | Events blocked by the WAF |
| Attack Type Distribution | Distribution of detected attack types |
| Attack Action Distribution | Allowed and blocked events |
| Attack Timeline | Attack activity over time |
| Top Source IP Addresses | Most frequently observed source IP addresses |
| Top Targeted Websites | Most frequently targeted websites |
| Alert Severity Distribution | Distribution of Wazuh rule levels |
| Recent Web Attack Events | Detailed security event records |

![Attack Analytics](../screenshots/dashboard/dashboard-attack-analytics.png)

## Import the Dashboard

The exported dashboard is available at:

[safeline-dashboard.ndjson](../dashboard/safeline-dashboard.ndjson)

1. Log in to the Wazuh Dashboard.
2. Navigate to Dashboard Management > Saved Objects.
3. Select Import and upload the NDJSON file.
4. Map the existing `wazuh-alerts-*` index pattern if prompted.
5. Open **SafeLine WAF - Security Monitoring Dashboard**.

Select an appropriate time range to display collected events.

## Dashboard Filters

Use the following DQL filters to investigate specific activity.

| Filter | DQL Query |
|---|---|
| All SafeLine events | `data.integration: "safeline"` |
| Blocked attacks | `data.integration: "safeline" AND data.action_name: "blocked"` |
| Allowed attacks | `data.integration: "safeline" AND data.action_name: "allowed"` |
| SQL Injection | `data.attack_name: "SQL Injection"` |
| Cross-Site Scripting | `data.attack_name: "Cross-Site Scripting"` |
| OS Command Injection | `data.attack_name: "OS Command Injection"` |
| File Inclusion | `data.attack_name: "File Inclusion"` |

## Recent Security Events

The recent events panel provides detailed information about individual security alerts, including attack type, source IP, targeted website, WAF action, rule severity, and request path.

![Recent Web Attack Events](../screenshots/dashboard/dashboard-recent-events.png)

## Notes

- Dashboard statistics reflect collected Wazuh alerts, not all HTTP traffic.
- Alert counts depend on the selected time range and active filters.
- Dashboard import may require index pattern mapping depending on the Wazuh version.

For integration setup, see the [Installation Guide](installation-guide.md).