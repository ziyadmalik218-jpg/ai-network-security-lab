# AI Network Defense Framework

An adaptive Web Application Firewall (WAF) framework that integrates attack simulation, security monitoring, local large language models, automated attack analysis, and dynamic WAF rule deployment.

## 1. Framework Architecture

The framework consists of two main components:

### Attack Simulation
- Attacker Bot
- Agentic Attacker
- Attack Dashboard

### AI Defense
- Nginx Reverse Proxy
- ModSecurity and OWASP Core Rule Set
- WAF Audit Log
- Detector and Event Worker
- n8n Automation Workflow
- Ollama with Qwen3:4b
- Automatic Rule Deployer
- WAF Dashboard

## 2. Defense Workflow

The framework processes HTTP traffic through two analysis paths:

- **Detected Traffic:** Traffic detected but not blocked by the WAF is forwarded directly to the Rule Builder when sufficient attack evidence is available.
- **Normal Traffic:** Traffic without WAF detection is analyzed by the LLM to identify potential attack attempts.

Generated rules undergo automated validation before deployment. The deployment mechanism includes configuration testing, rule ID allocation, backup, WAF reload, and rollback.

## 3. Prerequisites

- Ubuntu Server or a compatible Linux distribution
- Docker Engine
- Docker Compose v2
- Git
- Python 3
- OpenSSL
- cURL
- Internet connection for initial deployment

Recommended lab resources:

- CPU: 8 vCPU
- RAM: 16 GB
- Available storage: 50 GB

These are suggested resources rather than measured minimum requirements.

## 4. Installation

Clone the repository:

```bash
git clone https://github.com/ziyadmalik218-jpg/ai-network-security-lab.git

cd ai-network-security-lab

bash deploy.sh
```

The deployment script automatically performs:

1. Environment and token initialization.
2. Runtime directory creation.
3. TLS certificate generation.
4. Directory permission configuration.
5. Docker Compose validation.
6. Infrastructure startup.
7. Qwen3:4b model initialization.
8. n8n credential and workflow provisioning.
9. Framework startup.
10. Deployment verification.
11. Event Worker startup.

For a fresh installation, complete the initial n8n owner account setup through the browser when prompted by the deployment script.

## 5. Accessing the Framework

| Service | Address |
|---|---|
| Web Application | https://IP-VM:8443 |
| Attack Dashboard | http://IP-VM:8050 |
| WAF Dashboard | http://IP-VM:8060 |
| n8n | http://IP-VM:5678 |

The Ollama server, PostgreSQL, Redis, and Rule Deployer communicate through internal Docker networks.

The framework uses a locally generated TLS certificate. Browsers may display a certificate trust warning.

## 6. Operational Commands

### Start the framework

```bash
bash deploy.sh
```

### Verify the deployment

```bash
bash scripts/verify-deployment.sh
```

### Display container status

```bash
docker compose --profile analysis ps
```

### Monitor the Detector

```bash
docker compose logs -f detector
```

### Monitor the Event Worker

```bash
docker compose logs -f event-worker
```

### Monitor the Rule Deployer

```bash
docker compose logs -f rule-deployer
```

### Reset experimental data

```bash
bash reset.sh
```

The reset operation clears selected experimental logs, analysis databases, candidate rules, and AI-generated rules after confirmation. Models, credentials, TLS certificates, and rule backups are preserved.

### Stop the framework

```bash
bash stop.sh
```

## 7. AI Model

All active AI components use the same local model:

- Model: Qwen3:4b
- Runtime: Ollama
- Workflow orchestration: n8n

No external LLM API key is required.

## 8. Security Considerations

This framework is intended for authorized cybersecurity research, educational purposes, and isolated laboratory environments.

DVPWA is intentionally vulnerable and must not be exposed to public networks.

Environment secrets, generated TLS private keys, runtime databases, audit logs, and AI-generated rules are excluded from version control.

Automatically generated rules should be evaluated for blocking effectiveness and potential false positives.

## 9. Deployment Validation

Connectivity, authentication, directory permissions, WAF configuration, workflow execution, and Deployment API validation have been verified on the existing development VM.

Fresh installation and end-to-end deployment testing are required before the framework is considered release-ready.
