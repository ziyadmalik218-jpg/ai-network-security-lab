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

## 10. TLS Certificate and Local Domain Configuration

The framework automatically generates a self-signed TLS
certificate during deployment.

### 10.1. Certificate Location

The TLS certificate and private key are stored in:

- `nginx/certs/lab.test.pem`: Public TLS certificate.
- `nginx/certs/lab.test-key.pem`: TLS private key.

Only the public certificate should be transferred to the
client machine. Never distribute the private key.

The generated certificate is valid for 365 days and
supports the following hostnames:

- lab.test
- waf
- localhost

Use `https://lab.test:8443` to avoid hostname mismatch errors.

### 10.2. Obtain the Certificate from the VM

Run the following commands from the project directory
on the VM:

```bash
hostname -I

openssl x509 -in nginx/certs/lab.test.pem \
  -noout -subject -issuer -dates -fingerprint -sha256

openssl x509 -in nginx/certs/lab.test.pem \
  -outform DER -out ~/lab.test.cer

cp nginx/certs/lab.test.pem ~/lab.test.crt
```

The `.cer` file is intended for Windows clients,
while the PEM-formatted `.crt` file is intended
for Linux clients.

The following examples assume:

- VM username: ubuntu
- VM IP address: 192.168.1.100

Replace the username and IP address with your actual values.
SSH access to the VM is required for SCP transfers.

### 10.3. Windows Client Configuration

#### Download the certificate

Open PowerShell on the Windows client:

```powershell
scp ubuntu@192.168.1.100:~/lab.test.cer "$HOME\Downloads\lab.test.cer"
```

Verify the certificate fingerprint:

```powershell
certutil -hashfile "$HOME\Downloads\lab.test.cer" SHA256
```

Compare the SHA-256 hash with the fingerprint displayed
on the VM before trusting the certificate.

#### Install the certificate

Open PowerShell as Administrator:

```powershell
certutil -addstore Root "$HOME\Downloads\lab.test.cer"
```

Alternatively, use the graphical interface:

1. Open `certlm.msc`.
2. Select Trusted Root Certification Authorities.
3. Select Certificates.
4. Right-click and select All Tasks > Import.
5. Select the downloaded `lab.test.cer` file.
6. Complete the Certificate Import Wizard.

Only install certificates obtained from your trusted lab VM.

#### Configure the local domain

Open Notepad as Administrator:

```powershell
notepad C:\Windows\System32\drivers\etc\hosts
```

Add the following entry:

```text
192.168.1.100 lab.test
```

Replace the IP address with the actual VM IP address.
Remove any outdated entry for the same hostname.

Save the file and refresh the DNS cache:

```powershell
ipconfig /flushdns
```

Verify connectivity:

```powershell
Test-NetConnection lab.test -Port 8443

curl.exe -I https://lab.test:8443/
```

Restart the browser and open:

https://lab.test:8443

### 10.4. Linux Client Configuration (Ubuntu/Debian)

#### Download the certificate

Run the following command on the Linux client:

```bash
scp ubuntu@192.168.1.100:~/lab.test.crt ~/lab.test.crt
```

Verify the certificate fingerprint:

```bash
openssl x509 -in ~/lab.test.crt \
  -noout -fingerprint -sha256
```

Compare the fingerprint with the original certificate
on the VM.

#### Install the certificate

```bash
sudo apt install -y ca-certificates

sudo cp ~/lab.test.crt \
  /usr/local/share/ca-certificates/lab.test.crt

sudo update-ca-certificates
```

#### Configure the local domain

Edit the hosts file:

```bash
sudo nano /etc/hosts
```

Add the following entry:

```text
192.168.1.100 lab.test
```

Replace the IP address with the actual VM IP address.
Remove any outdated entry for the same hostname.

Verify domain resolution:

```bash
getent hosts lab.test
```

Verify HTTPS connectivity and certificate trust:

```bash
curl -I https://lab.test:8443/
```

Restart the browser and open:

https://lab.test:8443

### 10.5. Framework Access Using the Local Domain

| Service | Address |
|---|---|
| Web Application | https://lab.test:8443 |
| HTTP Redirect | http://lab.test:8080 |
| Attack Dashboard | http://lab.test:8050 |
| WAF Dashboard | http://lab.test:8060 |
| n8n Dashboard | http://lab.test:5678 |

Only the WAF HTTPS endpoint uses the generated TLS
certificate. The dashboards and n8n currently use HTTP.

### 10.6. Troubleshooting

If the browser displays a certificate warning:

- Verify that lab.test resolves to the correct VM IP.
- Verify that the certificate belongs to the running WAF.
- Verify that the certificate has not expired.
- Access the application using lab.test instead of the VM IP.
- Restart the browser after importing the certificate.
- Check the browser-specific trust store if necessary.

Some browsers and sandboxed applications use their own
certificate trust settings and may require a separate import.

If the framework generates a new certificate, remove the
previous certificate from the client trust store and import
the new certificate.

### 10.7. Remove the Trusted Certificate

On Windows, open `certlm.msc`, navigate to Trusted Root
Certification Authorities, and remove the lab.test
certificate after checking its fingerprint.

On Ubuntu/Debian:

```bash
sudo rm -f /usr/local/share/ca-certificates/lab.test.crt

sudo update-ca-certificates --fresh
```

Remove the lab.test entry from the client hosts file
when the laboratory is no longer used.

### 10.8. Security Notes

- Never distribute lab.test-key.pem.
- Do not commit generated certificates or private keys.
- Trust the lab certificate only on authorized lab clients.
- Verify the certificate fingerprint before importing it.
- Do not disable TLS certificate verification to bypass errors.
- Remove the trusted certificate after completing the experiment.
- This TLS configuration is intended for isolated laboratories,
  not production environments.
