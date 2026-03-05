# 🛡️ Real-Time AI Threat Intelligence Dashboard

> A production-grade, real-time network security monitoring platform that detects threats using stateful algorithms, streams events through Apache Kafka, and generates AI-powered explanations for every alert — all visualized on a live React dashboard.

![CI](https://github.com/bishalthakur0/Real-Time-AI-Threat-Intelligence-Dashboard/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python)
![Java](https://img.shields.io/badge/TypeScript-React-3178C6?logo=typescript)
![Kafka](https://img.shields.io/badge/Apache_Kafka-2.8-231F20?logo=apache-kafka)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker)
![License](https://img.shields.io/badge/License-MIT-green)

---

## 📸 Demo

> Dashboard showing live threat feed with AI explanations, severity badges, and real-time analytics

---

## ✨ Features

| Feature | Details |
|---|---|
| 🔴 **Live Packet Capture** | Scapy-based engine captures raw network packets at 1,000+ packets/sec |
| 🚨 **6 Attack Detectors** | Port scan, SSH brute force, DDoS flood, ARP spoofing, DNS tunneling, Wi-Fi deauth |
| 🤖 **AI Explanations** | Every HIGH/CRITICAL alert gets a plain-English explanation via OpenAI/Claude API |
| ⚡ **Real-Time Dashboard** | React + WebSockets — threats appear in < 500ms with zero page refresh |
| 📊 **Analytics** | Threat distribution charts, severity breakdown, historical search |
| 🎭 **Attack Simulator** | Built-in script to trigger realistic attacks for demos |
| 🐳 **One-Command Deploy** | `docker-compose up` starts the entire stack |
| 🔄 **CI/CD Pipeline** | GitHub Actions: lint → test → build → Docker validation |

---

## 🏗️ Architecture

```
Network Traffic
     │
     ▼
┌─────────────────┐    Kafka: raw-packets     ┌──────────────────────┐
│  Scapy Capture  │ ─────────────────────────▶│  Threat Detection    │
│  (Python)       │                           │  Engine (Python)     │
└─────────────────┘                           └──────────┬───────────┘
                                                         │
                                              Kafka: threat-alerts
                                                         │
                              ┌──────────────────────────▼───────────────┐
                              │          AI Explanation Service          │
                              │    (OpenAI / Claude API / Templates)     │
                              └──────────────────────────┬───────────────┘
                                                         │
                                              Kafka: ai-explanations
                                                         │
                              ┌──────────────────────────▼───────────────┐
                              │     FastAPI Backend + WebSocket Server   │
                              │           (PostgreSQL Storage)           │
                              └──────────────────────────┬───────────────┘
                                                         │ WebSocket
                              ┌──────────────────────────▼───────────────┐
                              │     React + TypeScript Dashboard         │
                              │   (Live Feed | Charts | AI Panel)        │
                              └──────────────────────────────────────────┘
```

---

## 🚀 Quick Start

### Prerequisites
- Docker & Docker Compose
- Git

### 1. Clone the repo
```bash
git clone https://github.com/bishalthakur0/Real-Time-AI-Threat-Intelligence-Dashboard.git
cd Real-Time-AI-Threat-Intelligence-Dashboard
```

### 2. Configure environment
```bash
cp .env.example .env
# Edit .env — set AI_PROVIDER=mock for demo (no API key needed)
# Or set AI_PROVIDER=openai and add OPENAI_API_KEY for real AI explanations
```

### 3. Start everything
```bash
docker-compose up --build
```

### 4. Open the dashboard
```
http://localhost:3000
```

### 5. Trigger a demo attack (in a new terminal)
```bash
cd simulator
pip install kafka-python
python simulator.py --attack all
```

Watch threats appear on the dashboard in real-time! 🎉

---

## 🔍 Detected Attack Types

| Attack | Detection Logic | Severity |
|---|---|---|
| **Port Scan** | >15 unique destination ports from same source in 5s | HIGH |
| **SSH Brute Force** | >6 connection attempts to port 22 in 30s | CRITICAL |
| **DDoS Flood** | >300 packets/sec to single target in 2s window | CRITICAL |
| **ARP Spoofing** | >5 ARP replies from same IP in 10s | HIGH |
| **DNS Tunneling** | DNS query label length >45 chars | HIGH |
| **Wi-Fi Deauth** | >8 802.11 deauth frames in 5s | HIGH |

---

## 🤖 AI Explanations

When a HIGH or CRITICAL alert fires, the AI service generates:
- **What is it?** — Plain-English description of the attack
- **Why dangerous?** — Specific risks to your network
- **Attacker's goal** — What they're trying to achieve
- **Recommended actions** — Step-by-step defence checklist
- **Severity rationale** — Why this severity was assigned

Works with **OpenAI GPT-4o-mini**, **Anthropic Claude**, or **built-in templates** (no API key needed).

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Packet Capture | Python 3.11, Scapy 2.5 |
| Event Streaming | Apache Kafka 7.5, Zookeeper |
| Threat Detection | Python (stateful sliding-window algorithms) |
| AI Service | OpenAI API / Anthropic Claude API / Templates |
| Backend API | FastAPI, SQLAlchemy (async), PostgreSQL |
| Real-Time Push | WebSockets (FastAPI native) |
| Frontend | React 18, TypeScript, Recharts, Custom CSS |
| Containerization | Docker, Docker Compose |
| CI/CD | GitHub Actions |

---

## 📁 Project Structure

```
├── capture/           # Scapy packet capture engine
├── detection/         # Threat detection with 6 rule modules
├── ai-service/        # AI explanation microservice
├── backend/           # FastAPI + WebSocket + PostgreSQL
├── frontend/          # React TypeScript dashboard
├── simulator/         # Attack simulation scripts
├── docker-compose.yml # Full stack orchestration
└── .github/workflows/ # CI/CD pipeline
```

---

## ⚙️ Configuration

| Variable | Default | Description |
|---|---|---|
| `AI_PROVIDER` | `mock` | `openai` / `anthropic` / `mock` |
| `OPENAI_API_KEY` | — | Your OpenAI API key |
| `ANTHROPIC_API_KEY` | — | Your Anthropic API key |
| `DEMO_MODE` | `true` | `true` = simulated traffic, `false` = live capture |
| `CAPTURE_INTERFACE` | `eth0` | Network interface for live capture |
| `PORT_SCAN_PORTS` | `15` | Port scan detection threshold |

---

## 📊 Performance

- **Kafka throughput**: 1,000+ events/second sustained
- **Detection latency**: < 50ms per packet
- **Dashboard latency**: < 500ms from capture to display
- **Concurrent WS clients**: Tested with 20+ simultaneous connections

---

## 🧪 Running Tests

```bash
# Python services
cd detection && pytest tests/ -v

# Frontend
cd frontend && npm test

# Full integration (requires Docker)
docker-compose up -d
python simulator/simulator.py --attack all
```

---

## 👤 Author

**Bishal Thakur** — [github.com/bishalthakur0](https://github.com/bishalthakur0)

---

## 📄 License

MIT License — see [LICENSE](LICENSE)
