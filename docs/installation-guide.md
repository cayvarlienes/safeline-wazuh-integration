# Installation Guide

This guide describes how to integrate SafeLine WAF with Wazuh SIEM using the Python event collector.

## 1. Prerequisites

- Ubuntu Server
- Running SafeLine WAF instance
- Running Wazuh Manager and Dashboard
- Wazuh Agent installed on the SafeLine host
- Python 3
- SafeLine API token

The lab architecture is available in the [README](../README.md).

For initial product installation, refer to the official documentation:

- [SafeLine WAF](https://github.com/chaitin/SafeLine)
- [Wazuh](https://documentation.wazuh.com/)
- [DVWA](https://github.com/digininja/DVWA)

## 2. Install Dependencies

On the SafeLine host:

```bash
sudo apt update
sudo apt install -y python3 python3-requests python3-urllib3
```

## 3. Configure the Collector

Run the following commands from the repository root.

Create a dedicated service account:

```bash
sudo useradd --system --user-group \
  --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin safeline-collector
```

Before using the account, ensure its numeric UID does not conflict with an existing container or service identity.

Create the required directories:

```bash
sudo install -d -o root -g safeline-collector -m 0750 \
  /opt/safeline-collector

sudo install -d -o safeline-collector -g safeline-collector -m 0750 \
  /var/lib/safeline-collector \
  /var/log/safeline
```

Install the collector and configuration file:

```bash
sudo install -o root -g safeline-collector -m 0640 \
  collector/collector.py \
  /opt/safeline-collector/collector.py

sudo install -o root -g safeline-collector -m 0640 \
  collector/config.example.json \
  /opt/safeline-collector/config.json
```

Edit the configuration:

```bash
sudo nano /opt/safeline-collector/config.json
```

```json
{
    "api_url": "https://safeline.example.com:9443/api/open/records",
    "api_token": "YOUR_SAFELINE_API_TOKEN",
    "state_db": "/var/lib/safeline-collector/state.db",
    "log_file": "/var/log/safeline/attack-events.json",
    "page_size": 100,
    "request_timeout": 30,
    "verify_ssl": true,
    "poll_interval": 10
}
```

Replace the API URL and token with your SafeLine instance details.

Keep TLS verification enabled and use a trusted certificate or CA bundle. Disabling verification should be limited to isolated lab environments.

## 4. Start the Collector Service

Install and enable the systemd service:

```bash
sudo install -m 0644 \
  collector/safeline-collector.service \
  /etc/systemd/system/safeline-collector.service

sudo systemctl daemon-reload
sudo systemctl enable --now safeline-collector
```

Verify the service:

```bash
sudo systemctl status safeline-collector
```

Monitor collector activity:

```bash
sudo journalctl -u safeline-collector -f
```

Collected events are written to:

```text
/var/log/safeline/attack-events.json
```

## 5. Configure the Wazuh Agent

On the SafeLine host, edit the Wazuh Agent configuration:

```bash
sudo nano /var/ossec/etc/ossec.conf
```

Add the following block inside the existing `ossec_config` section:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/safeline/attack-events.json</location>
</localfile>
```

Ensure the Wazuh logcollector process has read access to the log file.

Restart the agent:

```bash
sudo systemctl restart wazuh-agent
```

## 6. Install Custom Detection Rules

On the Wazuh Manager, copy the custom rules file from the repository.

Check that the custom rule IDs are not already in use.

```bash
sudo install -o root -g wazuh -m 0640 \
  wazuh/safeline_rules.xml \
  /var/ossec/etc/rules/safeline_rules.xml
```

Validate the configuration and restart the manager:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

For rule details, see [Detection Rules](detection-rules.md).

## 7. Import the Dashboard

Open the Wazuh Dashboard and navigate to Saved Objects.

Import the following file:

`dashboard/safeline-dashboard.ndjson`

Select or map the existing `wazuh-alerts-*` index pattern when required.

For additional information, see the [Dashboard Guide](dashboard-guide.md).

## 8. Verify the Integration

Generate a controlled web attack event against the authorized lab application.

Verify that:

- SafeLine records the security event.
- The collector retrieves and normalizes the event.
- Wazuh generates the corresponding alert.
- The event appears in the security monitoring dashboard.

Use the following dashboard filter:

```text
data.integration: "safeline"
```

Example results are available in [Attack Validation](attack-validation.md).

## Security Notes

- Never publish API tokens, credentials, or raw security logs.
- Run the collector with a dedicated, unprivileged account.
- Keep TLS certificate verification enabled outside isolated labs.
- Review file permissions and configure log retention before production deployment.

This guide assumes a fresh integration setup. Back up existing configurations before modifying an active deployment.