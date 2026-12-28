# Cyber Threat Intelligence (CTI) Platform — Backend API

Production-oriented Node.js, Express, TypeScript, and MongoDB backend foundation for the Cyber Threat Intelligence (CTI) Platform.

---

## 🚀 Features & Capabilities (Phase 1 Foundation)

- **IOC Detection Engine**: Regex-based detection & normalization for 8 threat indicator types:
  - `IPv4`
  - `IPv6`
  - `DOMAIN`
  - `URL`
  - `MD5`
  - `SHA1`
  - `SHA256`
  - `CVE`
- **Authentication & RBAC**: Password hashing via `bcryptjs`, JWT token management, and role-based access control (`ADMIN`, `ANALYST`, `VIEWER`).
- **Standardized API Responses**: Unified JSON success and error response formats across all endpoints.
- **Input Validation**: Schema validation using `Zod`.
- **Security**: Hardened HTTP security headers (`Helmet`), CORS protection, and IP rate limiting (`express-rate-limit`).
- **Structured Logging**: Log management powered by `Pino`.
- **Automated Test Suite**: Unit and integration tests using `Vitest` and `Supertest`.

---

## 🛠️ Technology Stack

- **Runtime**: Node.js ES Modules (v18+)
- **Language**: TypeScript 5+
- **Web Framework**: Express.js
- **Database**: MongoDB with Mongoose ODM
- **Security & Validation**: Zod, Helmet, CORS, jsonwebtoken, bcryptjs, express-rate-limit
- **Logger**: Pino & pino-http
- **Testing**: Vitest & Supertest

---

## 📁 Folder Structure

```text
backend/
├── src/
│   ├── config/             # Environment validation (env.ts) and DB connection (database.ts)
│   ├── controllers/        # Thin HTTP request controllers (auth, ioc)
│   ├── middleware/         # Auth, error, rateLimit, and Zod validation middlewares
│   ├── models/             # Mongoose models (User, IOC)
│   ├── routes/             # Express API router definitions (health, auth, ioc)
│   ├── services/           # Core business logic (AuthService, IOCService)
│   ├── validators/         # Zod schemas for input validation
│   ├── utils/              # API response format, async wrappers, IOC detector engine
│   ├── types/              # TypeScript type definitions
│   ├── integrations/       # Placeholder directory for Phase 2 CTI APIs
│   ├── app.ts              # Express application configuration
│   └── server.ts           # Server startup script
├── tests/
│   ├── unit/               # Unit tests (IOC detector regex engine)
│   └── integration/        # Integration tests (Health, Auth, IOC endpoints)
├── .env.example
├── package.json
├── tsconfig.json
└── README.md
```

---

## ⚙️ Setup & Environment Variables

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Configure your environment variables:

```env
NODE_ENV=development
PORT=5000

MONGODB_URI=mongodb://localhost:27017/cti_platform

JWT_SECRET=super_secret_jwt_key_change_in_production_cti_2026
JWT_EXPIRES_IN=7d

FRONTEND_URL=http://localhost:5173
```

---

## 🏃 Running Locally

### Install Dependencies
```bash
npm install
```

### Start Development Server
```bash
npm run dev
```

### Build for Production
```bash
npm run build
npm start
```

### Run Test Suite
```bash
npm test
```

---

## 📡 API Endpoint Reference

### Health Check

#### `GET /api/health`
Checks server status and MongoDB connectivity.

**Response:**
```json
{
  "success": true,
  "message": "CTI Backend is running",
  "timestamp": "2026-08-31T18:45:00.000Z",
  "data": {
    "database": {
      "isConnected": true,
      "readyState": "connected"
    }
  }
}
```

---

### Authentication

#### `POST /api/auth/register`
Register a new analyst or user.

**Request Body:**
```json
{
  "name": "Security Analyst",
  "email": "analyst@cti.org",
  "password": "SecretPassword123",
  "role": "ANALYST"
}
```

**Response (201 Created):**
```json
{
  "success": true,
  "message": "User registered successfully",
  "data": {
    "user": {
      "id": "66d3a8b41e2f4a1234567890",
      "name": "Security Analyst",
      "email": "analyst@cti.org",
      "role": "ANALYST",
      "createdAt": "2026-08-31T18:45:00.000Z"
    },
    "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
  }
}
```

#### `POST /api/auth/login`
Authenticate user credentials and receive JWT bearer token.

**Request Body:**
```json
{
  "email": "analyst@cti.org",
  "password": "SecretPassword123"
}
```

#### `GET /api/auth/me`
Retrieve currently authenticated user profile. (Requires `Authorization: Bearer <token>`)

---

### IOC Threat Intelligence

#### `POST /api/ioc/analyze`
Submits an indicator value for detection, normalization, and database storage.

**Request Body:**
```json
{
  "value": "185.220.101.7"
}
```

**Response:**
```json
{
  "success": true,
  "message": "IOC accepted for analysis",
  "data": {
    "ioc": {
      "_id": "66d3a9c51e2f4a9876543210",
      "value": "185.220.101.7",
      "type": "IPv4",
      "normalizedValue": "185.220.101.7",
      "riskScore": 0,
      "riskLevel": "UNKNOWN",
      "sources": {},
      "malware": [],
      "threatActors": [],
      "mitreTechniques": [],
      "analysisCount": 1,
      "createdAt": "2026-08-31T18:45:00.000Z",
      "updatedAt": "2026-08-31T18:45:00.000Z"
    }
  }
}
```

#### `GET /api/ioc`
List stored IOCs with pagination, filtering, and search.

**Query Parameters:**
- `page`: Page number (default: `1`)
- `limit`: Results per page (default: `20`)
- `search`: Value / domain substring search query
- `type`: Filter by type (`IPv4`, `IPv6`, `DOMAIN`, `URL`, `MD5`, `SHA1`, `SHA256`, `CVE`)
- `riskLevel`: Filter by level (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`)
- `sortBy`: Field to sort (`createdAt`, `riskScore`, `analysisCount`, `value`)
- `sortOrder`: `asc` or `desc`

Example request:
```http
GET /api/ioc?page=1&limit=20&type=IPv4&riskLevel=HIGH
```

#### `GET /api/ioc/:id`
Retrieve an IOC record by MongoDB `_id` or normalized indicator value.

---

### AI Threat Intelligence Layer (Phase 7)

The AI layer functions as an **Analyst Assistant** that synthesizes structured evidence collected across existing intelligence integrations (VirusTotal, AbuseIPDB, AlienVault OTX, NVD, MITRE ATT&CK). 

> [!IMPORTANT]
> **Authoritative Risk Score**: The AI does NOT calculate or modify indicator risk scores. The deterministic risk engine remains 100% authoritative.
> 
> **AI-Generated Analysis**: AI-generated analysis is an interpretive layer over collected threat intelligence and is not the authoritative source of truth.

#### AI Provider Abstraction

- Abstracted provider interface (`IAIProvider`) supporting:
  - `MockAIProvider` (Default rule-based analyst synthesizer for offline/testing use)
  - `OpenAIProvider` (OpenAI REST API)
  - `GeminiProvider` (Google Gemini REST API)
- Selected via `AI_PROVIDER` environment variable with server-side API key configuration (`AI_API_KEY`).

#### Prompt Injection Security Model

- Treats all external threat intelligence fields as **untrusted data**.
- Enforces strict separation between System Instructions and Untrusted Data blocks (`<untrusted_evidence>`).
- Directs AI to ignore prompt injection attempts embedded within CTI text.

#### AI API Endpoints

- `POST /api/ai/summary` - Accepts `{ "investigationId": "..." }`, returns concise threat assessment, key findings, confidence, and limitations.
- `POST /api/ai/explain` - Accepts `{ "investigationId": "..." }`, returns evidence explanation, source breakdown, and MITRE ATT&CK interpretation.
- `POST /api/ai/recommendations` - Accepts `{ "investigationId": "..." }`, returns priority-ranked defensive analyst actions.
- `POST /api/ai/analyze` - Accepts `{ "investigationId": "..." }`, returns full AI analysis result.

---

## 🔮 Future Development Roadmap

- **Phase 8: Autonomous Response & SIEM Integration**

