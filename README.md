# TCP Sentinel

TCP Sentinel is a defensive TCP network monitoring and intrusion detection project. It captures TCP packet metadata, analyzes traffic patterns, stores detection indicators and alerts, and presents results through a web dashboard.

The project also includes a separate browser-based secure chat client. The client encrypts messages locally, sends encrypted envelopes through a relay, and requires peer identity verification before enabling message sending.

> Detection indicators need analyst review. They do not prove that an attack occurred. Capture traffic only on networks you are authorized to monitor.

## Problem

Administrators need to review network traffic and recognize patterns such as repeated connection attempts, unusual SYN activity, connection bursts, or access to many destination ports. Manual review becomes difficult as traffic and alert history grow.

Security results also need clear context. A heuristic indicator should help an administrator investigate suspicious activity without presenting it as a confirmed attack.

## Proposed Solution

TCP Sentinel combines:

- TCP packet metadata capture without storing packet payloads.
- Traffic analysis by source address, destination port, TCP flags, packet size, and time window.
- Configurable rules for identifying suspicious traffic patterns.
- Risk scores and stored detection evidence.
- Alert search and status management.
- Optional IP reputation enrichment.
- Isolation Forest anomaly candidates for analyst review.
- A FastAPI backend and SQLAlchemy database layer.
- A browser dashboard for monitoring and investigation.
- A separate end-to-end encrypted chat client with peer safety-number verification.

## Features

### Network monitoring

- Capture TCP packet metadata from an authorized interface.
- Store source and destination IP addresses, ports, TCP flags, packet size, and timestamp.
- Track packet rates and source activity across time windows.
- View stored traffic records and source activity.

### Threat detection and alerts

- Potential port-scan indicators.
- Abnormal SYN-rate indicators.
- Connection-burst indicators.
- Repeated-connection indicators.
- Configurable detection thresholds and cooldowns.
- Alert deduplication.
- Risk scores from 0 to 100.
- Alert states: new, acknowledged, resolved, and false positive.

### Anomaly detection

- Isolation Forest anomaly candidates.
- Feature-based output for analyst review.
- Model status and evaluation support.
- Anomaly scores are model-relative indicators, not risk scores or proof of an attack.

### IP intelligence and incident reports

- Source IP analysis using stored traffic and detection records.
- Optional external IP reputation lookup.
- Graceful handling when the reputation provider is unavailable.
- Incident report generation and report history.

### Secure Chat

- Browser account registration and sign-in.
- Local browser storage for protocol identity and private keys.
- Public prekey publication to the relay.
- Safety-number generation and peer identity verification.
- Encrypted message sending and receiving.
- The relay transports encrypted message envelopes; it does not receive message plaintext.

## Architecture

```mermaid
flowchart TD
    A["Authorized network interface"] --> B["Scapy TCP capture"]
    B --> C["Metadata parsing"]
    C --> D["Traffic analysis windows"]
    D --> E["Rule-based detection"]
    D --> F["Isolation Forest candidates"]
    E --> G["Risk scoring and alert management"]
    F --> G
    G --> H["SQLAlchemy database"]
    H --> I["FastAPI backend"]
    I --> J["Sentinel HTML, CSS, and JavaScript dashboard"]

    K["Secure Chat browser client"] --> L["Local protocol keys and encryption"]
    L --> M["Secure Chat relay"]
    M --> K
```

The Sentinel monitoring services and Secure Chat relay run separately. The chat client performs encryption and decryption in the browser.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, FastAPI, Uvicorn |
| TCP packet capture | Scapy |
| Database | SQLite, SQLAlchemy |
| Anomaly detection | Scikit-learn Isolation Forest |
| Data processing | Pandas, NumPy |
| Sentinel dashboard | HTML, CSS, JavaScript |
| Dashboard chart | Browser canvas rendering |
| Secure Chat frontend | JavaScript, Vite |
| Chat protocol integration | Signal Protocol SDK |
| Testing | Pytest |

## Project Structure

```text
project-tcp-sentinel-ai-powered-real/
├── backend/
│   ├── api/
│   ├── schemas/
│   └── services/
├── capture/
├── detection/
├── ml_engine/
├── intelligence/
├── alerts/
├── database/
├── dashboard/
│   ├── index.html
│   ├── styles.css
│   ├── app.js
│   ├── threats.html
│   ├── threats.css
│   ├── threats.js
│   └── soc-design-system.css
├── secure-chat-client/
│   ├── src/
│   ├── index.html
│   └── package.json
├── secure_chat_relay/
├── tests/
├── docs/
├── .env.example
├── requirements.txt
└── main.py
```

## System Requirements

- Windows or Linux.
- Python 3.13 recommended for the current setup.
- Node.js and npm for the Secure Chat frontend.
- Npcap on Windows for Scapy packet capture.
- Suitable interface permissions for packet capture.

## Installation

### Windows PowerShell

Clone the repository and enter its folder:

```powershell
git clone https://github.com/PCcreater19/project-tcp-sentinel-ai-powered-real.git
Set-Location .\project-tcp-sentinel-ai-powered-real
```

Create a Python virtual environment and install backend packages:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Install Secure Chat frontend packages:

```powershell
Set-Location .\secure-chat-client
npm install
Set-Location ..
```

### Linux

```bash
git clone https://github.com/PCcreater19/project-tcp-sentinel-ai-powered-real.git
cd project-tcp-sentinel-ai-powered-real
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cd secure-chat-client
npm install
cd ..
```

## Environment Configuration

Copy the example configuration file in the project root.

### Windows PowerShell

```powershell
Copy-Item .env.example .env
```

### Linux

```bash
cp .env.example .env
```

Edit `.env` and set only the values required by your local configuration. Keep API keys and secrets out of source control. Do not commit `.env`.

The Secure Chat client defaults to the local relay at `http://127.0.0.1:8010`. To override it, create `secure-chat-client/.env` with:

```env
VITE_CHAT_RELAY_URL=http://127.0.0.1:8010
```

Private chat keys must remain in browser protocol storage; do not put them in environment files.

## Step-by-Step: Run the Application

Run each service in a separate terminal from the project root.

### Step 1: Start the Sentinel API and dashboard

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Open:

- Overview: `http://localhost:8000/`
- Threat Analysis: `http://localhost:8000/static/threats.html`
- API documentation: `http://localhost:8000/docs`

### Step 2: Start the Secure Chat relay

In a second terminal at the project root:

```powershell
.\.venv\Scripts\python.exe -m uvicorn secure_chat_relay.main:app --host 127.0.0.1 --port 8010 --reload
```

Relay API documentation:

- `http://localhost:8010/docs`

### Step 3: Start the Secure Chat frontend

In a third terminal:

```powershell
Set-Location .\secure-chat-client
npm run dev -- --host localhost
```

Open:

- Secure Chat: `http://localhost:5173/`

Use `localhost` consistently for the dashboard and chat pages if you want their snowfall preference to synchronize between ports.

### Step 4: Optionally start authorized packet capture

Packet capture is a separate process. Replace `Ethernet` with the name of an interface you are authorized to monitor.

```powershell
.\.venv\Scripts\python.exe main.py --interface "Ethernet"
```

Stop capture with `Ctrl+C`.

On Linux, for example:

```bash
sudo .venv/bin/python main.py --interface eth0
```

Replace `eth0` with your authorized interface name. Capture permissions depend on the operating system and network interface.

## Using Secure Chat

1. Open the chat client in two separate browser profiles or browsers.
2. Register or sign in using one account in each profile.
3. Enter the other account’s username.
4. Generate the peer safety number.
5. Compare the numbers through a trusted channel outside the chat.
6. Confirm the matching number in the client.
7. Send a message after peer verification.

The relay does not establish peer identity trust by itself. Users must compare the safety number independently.

## API Overview

The running FastAPI documentation at `/docs` is the authoritative reference for request and response schemas.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/v1/traffic/summary` | Traffic summary |
| `GET` | `/api/v1/traffic/records` | TCP traffic records |
| `GET` | `/api/v1/alerts` | Search and filter alerts |
| `GET` | `/api/v1/alerts/{alert_id}` | Alert details |
| `PATCH` | `/api/v1/alerts/{alert_id}/status` | Update alert status |
| `GET` | `/api/v1/threats/summary` | Threat summary |
| `GET` | `/api/v1/threats/sources/{ip}` | Source IP analysis |
| `POST` | `/api/v1/intelligence/ip/{ip}/lookup` | Request a reputation lookup |
| `GET` | `/api/v1/reports` | List incident reports |
| `POST` | `/api/v1/reports` | Generate an incident report |
| `GET` | `/api/v1/ml/status` | Machine-learning model status |
| `GET` | `/api/v1/ml/anomalies` | Retrieve anomaly candidates |

Secure Chat relay routes cover authentication, device registration, public identity and prekey lookup, encrypted message submission, inbox retrieval, and message acknowledgement. See the relay’s `/docs` page for its schemas.

## Testing

Run backend tests from the project root.

### Windows PowerShell

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Build the Secure Chat frontend:

```powershell
Set-Location .\secure-chat-client
npm run build
Set-Location ..
```

Tests use test databases and synthetic packet metadata. They do not require capturing traffic from an external network.

## Screenshots

Add current application screenshots under `docs/screenshots/`, then update these image links:

- Network Overview: `docs/screenshots/overview.png`
- Threat Analysis: `docs/screenshots/threat-analysis.png`
- Secure Chat: `docs/screenshots/secure-chat.png`

## Security and Privacy

- Monitor only networks for which you have authorization.
- The capture module is designed to store packet metadata, not packet payloads or credentials.
- Detection rules produce indicators for investigation; they do not confirm attacks.
- Reputation lookups may send the queried IP address to the configured provider.
- Keep API keys and secrets out of source control.
- Secure Chat security depends on the browser, local key storage, protocol configuration, and correct out-of-band peer verification.
- Do not expose local development services publicly without suitable authentication, transport security, and deployment hardening.

## Limitations

- Packet capture depends on interface permissions and operating-system support.
- SQLite is intended for initial development; higher-volume deployments may require PostgreSQL and database migrations.
- Rule-based detections may produce false positives.
- Isolation Forest output is an anomaly indicator and depends on representative training data.
- External reputation data can be unavailable or incomplete.
- Secure Chat has not been independently audited and should not be treated as a production messaging service without a security review.

## Future Improvements

- PostgreSQL support and schema migrations.
- Additional historical traffic and alert analytics.
- Broader model evaluation using representative labeled traffic.
- Role-based dashboard access and audited administrative workflows.
- Expanded Secure Chat device management and key lifecycle workflows.
- Deployment hardening, monitoring, and independent security assessment.
