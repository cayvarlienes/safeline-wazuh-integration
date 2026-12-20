# Attack Validation

## Overview

Four web attack scenarios were tested against DVWA in an isolated lab environment to validate SafeLine WAF detection, blocking capabilities, and Wazuh SIEM alert generation.

## 1. SQL Injection

SQL Injection attempts were detected and blocked by SafeLine WAF. The corresponding security events were collected and classified by Wazuh.

**Wazuh Rule:** 100501 — Level 12

### SafeLine Detection

![SQL Injection Detection](../screenshots/sql-injection/safeline-detection.png)

### Wazuh Alert

![SQL Injection Alert](../screenshots/sql-injection/wazuh-alert.png)

## 2. Cross-Site Scripting (XSS)

Cross-Site Scripting attempts were detected and blocked by SafeLine WAF, generating corresponding security alerts in Wazuh.

**Wazuh Rule:** 100502 — Level 10

### SafeLine Detection

![XSS Detection](../screenshots/cross-site-scripting/safeline-detection.png)

### Wazuh Alert

![XSS Alert](../screenshots/cross-site-scripting/wazuh-alert.png)

## 3. OS Command Injection

An OS Command Injection attempt was initially allowed under the existing WAF protection settings. After switching to Strict Mode, a subsequent attempt was detected and blocked.

This scenario demonstrates how WAF protection settings can influence attack prevention.

**Wazuh Rule:** 100505 — Level 13

### SafeLine Allowed Event

![Allowed Command Injection](../screenshots/os-command-injection/safeline-allowed-event.png)

### SafeLine Blocked Event

![Blocked Command Injection](../screenshots/os-command-injection/safeline-blocked-event.png)

### Wazuh Alert

![Command Injection Alert](../screenshots/os-command-injection/wazuh-alert.png)

## 4. File Inclusion

A File Inclusion attempt was detected and blocked by SafeLine WAF. The corresponding event was collected and classified by Wazuh.

**Wazuh Rule:** 100506 — Level 12

### SafeLine Detection

![File Inclusion Detection](../screenshots/file-inclusion/safeline-detection.png)

### Wazuh Alert

![File Inclusion Alert](../screenshots/file-inclusion/wazuh-alert.png)

## Validation Summary

| Attack Type | WAF Detection | WAF Blocking | Wazuh Alert |
|---|---|---|---|
| SQL Injection | Passed | Passed | Passed |
| Cross-Site Scripting | Passed | Passed | Passed |
| OS Command Injection | Passed | Passed | Passed |
| File Inclusion | Passed | Passed | Passed |

The results confirm successful detection, blocking, and SIEM alert generation for the tested scenarios.

These results are specific to the lab environment and do not represent comprehensive protection against all attack variations.

All tests were performed against an authorized vulnerable application in an isolated environment.