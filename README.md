# SecByte SOC V5

[![Python](https://img.shields.io/badge/Python-3.11%E2%80%933.13-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Next.js](https://img.shields.io/badge/Frontend-Next.js-black?logo=next.js)](https://nextjs.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/Docker-Supported-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)

A standalone **Security Operations Center (SOC) lab console** built as an end-of-studies project. It unifies asset inventory, host telemetry, security event ingestion, detection rules, alerting, and incident tracking inside a single local interface.

![SecByte SOC Dashboard](docs/dashboard.png)

> **Security Notice:** This is a single-admin local lab console. Do not expose it directly to the public internet, and never commit or share `.local/` or `.simulation/` directories (they contain the local SQLite database, generated admin credentials, and SSH keys).

## Key Features

- **Live Feed & Wazuh Connector:** Ingest Wazuh archives from an Ubuntu manager over SSH, or test without a VM using the built-in simulated stream.
- **Detection Engine:** Eight built-in detection rules evaluating imported JSON/JSONL signal payloads (`docs/signals-example.json` and `docs/wazuh-example.json`).
- **Threat Hunting & Alerts:** 24-hour activity heatmap filtered by severity, normalized JSON event inspection, and temporal event correlation around any alert.
- **Incident Management & Audit Log:** Escalate alerts directly into tracked incidents with analyst notes, status transitions (`Resolved`), and audit history.
- **Host Telemetry Agent:** Lightweight Python agent (`psutil`) reporting local CPU, RAM, and disk metrics every 15 seconds.
- **Reporting:** Export incident/security reports in PDF and asset inventories in CSV.
- **Isolated Modes:** Separate `Demo` (pre-seeded synthetic dataset) and `Live` (starts clean) workspaces within the same database.

## Project Structure

```text
SecByte-SOC-V5/
├── backend/       # FastAPI backend, detection engine, SQLite/PostgreSQL models & tests
├── frontend/      # Next.js web console (Console.tsx)
├── agent/         # Lightweight local telemetry & macOS security event agent
├── bridge/        # Wazuh SSH archive reader & live stream simulator
├── docs/          # Guides, screenshots, and sample JSON payloads
├── docker-compose.yml
├── launch.py
└── Makefile
