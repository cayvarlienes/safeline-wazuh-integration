# SafeLine WAF & Wazuh SIEM Integration

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Ubuntu-E95420?logo=ubuntu&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

## Overview

This project demonstrates the integration of SafeLine Web Application Firewall (WAF) with Wazuh SIEM in a controlled cybersecurity lab environment.

A custom Python collector retrieves security events from the SafeLine API, normalizes them, and forwards them to Wazuh through its log collection mechanism. Custom detection rules and a dedicated dashboard provide centralized visibility into web attacks and WAF actions.

## Lab Architecture

![Lab Topology](architecture/lab-topology.png)

| Component | Purpose |
|---|---|
| SafeLine WAF | Web attack detection and prevention |
| DVWA | Vulnerable web application for security testing |
| Wazuh SIEM | Security monitoring and alert generation |
| Python Collector | API-based security event collection |
| VirtualBox | Isolated virtual lab environment |
| Ubuntu Server | Operating system |
| Docker | Application deployment |

## Integration Workflow

```mermaid
flowchart LR
    A[SafeLine WAF] --> B[SafeLine API]
    B --> C[Python Collector]
    C --> D[JSON Logs]
    D --> E[Wazuh Agent]
    E --> F[Wazuh SIEM]
    F --> G[Security Dashboard]
```

## Key Features

- Automated security event collection through the SafeLine API
- JSON event normalization and UTC timestamp conversion
- Persistent event deduplication using SQLite
- Custom Wazuh detection rules
- Allowed and blocked attack visibility
- Dedicated security monitoring dashboard
- Hardened systemd service configuration

## Attack Validation

Four web attack scenarios were tested in the isolated DVWA environment.

| Attack Type | WAF Detection | WAF Blocking | Wazuh Alert |
|---|---|---|---|
| SQL Injection | Yes | Yes | Yes |
| Cross-Site Scripting | Yes | Yes | Yes |
| OS Command Injection | Yes | Yes | Yes |
| File Inclusion | Yes | Yes | Yes |

### SafeLine WAF Detection

![SafeLine Detection](screenshots/sql-injection/safeline-detection.png)

### Wazuh SIEM Alert

![Wazuh Alert](screenshots/sql-injection/wazuh-alert.png)

Additional attack scenarios and screenshots are available in the [Attack Validation](docs/attack-validation.md) document.

## Security Monitoring Dashboard

The custom Wazuh dashboard provides visibility into attack types, WAF actions, alert severity, source IP addresses, targeted websites, and recent security events.

![Dashboard Overview](screenshots/dashboard/dashboard-overview.png)

![Attack Analytics](screenshots/dashboard/dashboard-attack-analytics.png)

## Repository Structure

```text
safeline-wazuh-integration/
├── architecture/
├── collector/
├── dashboard/
├── docs/
├── samples/
├── screenshots/
├── wazuh/
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

## Documentation

| Document | Description |
|---|---|
| [Installation Guide](docs/installation-guide.md) | Integration setup and configuration |
| [Detection Rules](docs/detection-rules.md) | Custom Wazuh detection rules |
| [Dashboard Guide](docs/dashboard-guide.md) | Dashboard import and configuration |
| [Attack Validation](docs/attack-validation.md) | Tested scenarios and results |

## Validation and Limitations

The integration was validated in a controlled lab environment. The collector was also tested for API communication, event normalization, duplicate prevention, and non-root service execution.

The results demonstrate the tested scenarios rather than comprehensive WAF protection. Production deployments require trusted TLS certificates, appropriate access controls, and additional operational testing.

## References

- [SafeLine WAF](https://github.com/chaitin/SafeLine)
- [Wazuh Documentation](https://documentation.wazuh.com/)
- [Damn Vulnerable Web Application](https://github.com/digininja/DVWA)

## Disclaimer

This project was developed for educational purposes and defensive security research in an authorized lab environment.

## License

This project is licensed under the [MIT License](LICENSE).