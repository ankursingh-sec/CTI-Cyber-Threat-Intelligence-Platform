# Cyber Threat Intelligence (CTI) Platform V1

A production-ready, enterprise-grade Cyber Threat Intelligence (CTI) platform built with React, TypeScript, Express, PostgreSQL (Prisma ORM), Redis, BullMQ async processing, Socket.IO real-time telemetry, and multi-source threat intelligence integrations.

---

## Architectural Overview

```
                    ┌─────────────────────┐
                    │   React Frontend    │
                    │ TypeScript + Vite   │
                    └──────────┬──────────┘
                               │
                         HTTPS / WSS
                               │
                               ▼
                    ┌─────────────────────┐
                    │   Express Backend   │
                    │                     │
                    │ JWT Auth & RBAC     │
                    │ Request Validation  │
                    │ Rate Limiting       │
                    │ Security Headers    │
                    └──────────┬──────────┘
                               │
                 ┌─────────────┼─────────────┐
                 │             │             │
                 ▼             ▼             ▼
           PostgreSQL       Redis        Socket.IO
            + Prisma         │              │
                 ▲           │              │
                 │           ▼              │
                 │       BullMQ             │
                 │           │              │
                 │           ▼              │
                 │     ┌─────────────┐      │
                 └─────│   Worker    │──────┘
                       └──────┬──────┘
                              │
                ┌─────────────┼─────────────┐
                ▼             ▼             ▼
           VirusTotal    AbuseIPDB         OTX
                │             │             │
                └─────────────┼─────────────┘
                              ▼
                             NVD
                              │
                              ▼
                        MITRE / Malware
                              │
                              ▼
                         Threat Actors
                              │
                              ▼
                         Correlation
                              │
                              ▼
                           Timeline
                              │
                              ▼
                          Gemini AI
                              │
                              ▼
                         PostgreSQL
```

---

## Tech Stack

### Frontend
- **Framework**: React 19 + TypeScript + Vite
- **UI & Iconography**: Lucide React + TailwindCSS
- **Charts**: Recharts
- **Real-Time Client**: Socket.IO Client
- **API Client**: Axios with JWT Interceptors

### Backend
- **Runtime**: Node.js (TypeScript) + Express
- **Database & ORM**: PostgreSQL + Prisma ORM
- **Async Queue & Cache**: Redis + BullMQ
- **Real-Time**: Socket.IO with JWT Authentication & User Rooms
- **Worker Process**: Standalone BullMQ Worker (`src/worker.ts`)
- **Logging & Security**: Pino structured logging, Helmet security headers, Express Rate Limiter, Zod request validation

### CTI Integrations
- **VirusTotal API**
- **AbuseIPDB API**
- **AlienVault OTX API**
- **NIST NVD (CVE) API**
- **MITRE ATT&CK Enterprise Matrix**
- **Malware & Threat Actor Intelligence Engine**
- **Cybersecurity News Ingestion**
- **Google Gemini AI Threat Synthesis**

---

## Features

1. **Async Job Architecture**: Non-blocking CTI indicator submission returning HTTP 202 Accepted.
2. **Real-Time Progress**: Live Socket.IO progress stages (`VIRUSTOTAL`, `ABUSEIPDB`, `OTX`, `NVD`, `RISK_SCORING`, `CORRELATION`, `TIMELINE`, `AI_ANALYSIS`).
3. **User Ownership Isolation**: User-scoped private investigations and private Socket.IO rooms (`user:<userId>`).
4. **Shared Global Baseline**: Shared threat intelligence caching (`global:vt:...`, `global:otx:...`, `global:cve:...`) while preserving individual user investigation privacy.
5. **Multi-Hop Correlation Engine**: Automated entity correlation graphing up to depth 3 with AI correlation briefings.
6. **Chronological Threat Timeline**: Unified event timeline for IOCs, Threat Actors, Malware Families, CVEs, and Cybersecurity News.
7. **Multi-User RBAC**: Strict role enforcement (`ADMIN`, `ANALYST`, `VIEWER`).

---

## Local Development Setup

### 1. Prerequisites
- Node.js (v20+)
- PostgreSQL database
- Redis server (optional; inline fallback runner activates if Redis is offline)

### 2. Environment Configuration
Create `.env` inside `backend/`:
```bash
NODE_ENV=development
PORT=5000

DATABASE_URL="postgresql://postgres:postgres@localhost:5432/cti_platform?schema=public"

JWT_SECRET=super_secret_jwt_key_change_in_production_cti_2026
JWT_EXPIRES_IN=7d
FRONTEND_URL=http://localhost:5173

REDIS_URL=redis://localhost:6379

VIRUSTOTAL_API_KEY=your_virustotal_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
OTX_API_KEY=your_otx_key
NVD_API_KEY=your_nvd_key

AI_PROVIDER=gemini
GEMINI_API_KEY=your_gemini_key
GEMINI_MODEL=gemini-3.8-flash
```

Create `.env` inside `frontend/`:
```bash
VITE_API_URL=http://localhost:5000
```

### 3. Install & Start Services
```bash
# Install root dependencies
npm install

# Generate Prisma Client & apply migrations
cd backend
npx prisma generate
npx prisma migrate deploy

# Start Express Backend API Server
npm run dev

# In a separate terminal, start Background Worker Process
npm run worker

# In a separate terminal, start Frontend Dev Server
npm --prefix ../frontend run dev
```

---

## Docker & Containerized Deployment

Run full containerized environment (PostgreSQL, Redis, Backend, Worker, Frontend):
```bash
# Set CTI API keys in environment or .env file
export GEMINI_API_KEY=your_gemini_key

# Start all containerized services via Docker Compose
docker-compose up -d --build
```
Access points:
- **Frontend App**: `http://localhost:80`
- **Backend API**: `http://localhost:5000`
- **Health Probe**: `http://localhost:5000/api/health`
- **Readiness Probe**: `http://localhost:5000/api/health/ready`

---

## Testing & Verification

Run backend integration and unit test suite (24 test suites / 202 tests):
```bash
cd backend
npm test
```

Run TypeScript compilation check:
```bash
# Backend build check
cd backend
npm run build

# Frontend build check
cd frontend
npm run build
```

---

## Production Security & Hardening Checklist

- [x] **JWT Hardening**: Strong secret validation & expiration handling.
- [x] **RBAC Protection**: Role enforcement on sensitive management routes (`ADMIN`, `ANALYST`, `VIEWER`).
- [x] **CORS Origin Restriction**: Strict origin validation against `env.FRONTEND_URL`.
- [x] **Security HTTP Headers**: Express Helmet headers with CSP protection.
- [x] **Rate Limiting**: Endpoint-level rate limits on `/api/auth/login`, `/api/auth/register`, `/api/ioc/analyze`, and `/api`.
- [x] **Payload Limits**: Enforced 1MB JSON body limit on Express parser.
- [x] **Observability**: Pino structured JSON logs with correlation Request IDs (`X-Request-ID`).
- [x] **Health Probes**: Liveness (`GET /api/health`) and Readiness (`GET /api/health/ready`) probes.
- [x] **Graceful Shutdown**: SIGTERM/SIGINT signal handlers cleanly closing HTTP server, Socket.IO, Redis, BullMQ worker, and Prisma PostgreSQL connection.
- [x] **Secret Audit**: Zero server-side API keys exposed in frontend bundle or server logs.

