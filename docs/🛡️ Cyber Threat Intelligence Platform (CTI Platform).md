# 🛡️ Cyber Threat Intelligence Platform (CTI Platform)

## Team Technical Specification

### Project Goal

We are building a web-based **Cyber Threat Intelligence Platform** for security analysts.

The platform collects threat intelligence from multiple sources, normalizes and correlates the information, calculates a threat/risk score, maps relevant activity to MITRE ATT&CK, and presents the results through a professional SOC-style dashboard.

The goal is to provide a **single platform for investigating Indicators of Compromise (IOCs)** instead of requiring analysts to manually check multiple intelligence sources.

---

# 1. What Our Platform Does

A user can submit an indicator such as:

```text
IP Address
Domain
URL
MD5
SHA1
SHA256
CVE
```

Example:

```text
185.220.101.7
```

The platform will:

```text
IOC
 ↓
Identify IOC Type
 ↓
Query Threat Intelligence Sources
 ↓
Normalize Results
 ↓
Correlate Intelligence
 ↓
Calculate Risk Score
 ↓
Find Related Malware
 ↓
Find Related Threat Actors
 ↓
Map MITRE ATT&CK Techniques
 ↓
Store Investigation
 ↓
Generate AI Threat Summary
 ↓
Display Threat Report
```

---

# 2. Example User Experience

The analyst enters:

```text
185.220.101.7
```

The platform identifies:

```text
Type: IPv4
```

Then retrieves intelligence.

Example:

```text
VirusTotal
34 / 92 detections

AbuseIPDB
95 / 100 abuse score

AlienVault OTX
12 sightings
```

The platform correlates this information.

Final result:

```text
Threat Score: 87 / 100

Risk Level: HIGH
```

Then it shows:

```text
Related Malware
Related Threat Actors
MITRE ATT&CK Techniques
Historical Activity
AI Threat Summary
Recommended Analyst Actions
```

---

# 3. Overall Architecture

```text
                         USER
                           │
                           ▼
                ┌────────────────────┐
                │   React Frontend   │
                │    SOC Dashboard   │
                └─────────┬──────────┘
                          │
                     REST API
                          │
                          ▼
                ┌────────────────────┐
                │   Node.js Backend  │
                │      Express       │
                └─────────┬──────────┘
                          │
              ┌───────────┼────────────┐
              │           │            │
              ▼           ▼            ▼
          MongoDB       Redis      CTI Engine
                                      │
                       ┌──────────────┼──────────────┐
                       │              │              │
                       ▼              ▼              ▼
                  VirusTotal      AbuseIPDB         OTX
                       │              │              │
                       └──────────────┼──────────────┘
                                      ▼
                              Correlation Engine
                                      │
                           ┌──────────┴─────────┐
                           ▼                    ▼
                       Risk Score            MITRE
                           │
                           ▼
                       AI Service
                           │
                           ▼
                    Threat Report
```

---

# 4. Technology Stack

## Frontend

```text
React
Vite
TypeScript
Tailwind CSS
React Router
Axios
Recharts
Lucide React
Socket.IO Client
```

Purpose:

- Dashboard
- IOC search
- Threat reports
- Charts
- Tables
- Malware pages
- Threat actor pages
- CVE pages
- MITRE pages
- Timeline
- Responsive mobile UI

---

# 5. Backend

```text
Node.js
TypeScript
Express.js
```

Purpose:

- REST API
- Authentication
- Business logic
- IOC analysis orchestration
- CTI API coordination
- Database interaction
- Risk engine integration
- AI service communication

---

# 6. Database

## MongoDB

MongoDB stores our application and intelligence data.

Main collections:

```text
users
iocs
threat_reports
malware
threat_actors
cves
mitre_techniques
relationships
analysis_history
```

MongoDB is used because our threat intelligence data is highly variable and contains nested relationships.

---

# 7. Cache / Queue

## Redis

Redis will be used later for:

### Caching

```text
IOC
 ↓
Redis
 ↓
Already analyzed?
 ↓
Return cached result
```

This reduces external API calls.

### Background Jobs

Use Redis + BullMQ later for:

```text
IOC analysis
Threat intelligence collection
AI summarization
Periodic updates
```

---

# 8. Real-Time Communication

## Socket.IO

Used later to show live analysis progress.

Example:

```text
Analyzing IOC...

✓ IOC identified
✓ VirusTotal completed
✓ AbuseIPDB completed
✓ OTX completed
✓ MITRE mapping completed
⏳ Generating AI summary...
```

---

# 9. AI

AI will NOT independently determine whether an IOC is malicious.

Instead:

```text
Threat Intelligence
       ↓
Correlation Engine
       ↓
Structured Threat Report
       ↓
AI
       ↓
Human-readable Summary
```

AI will generate:

- Threat summary
- Explanation
- Analyst recommendations
- Important findings

Example:

```text
This indicator has a high-risk reputation based on
multiple independent intelligence sources. It has been
associated with malicious infrastructure and suspicious
activity.

Recommended actions:

• Investigate historical network connections
• Search firewall and DNS logs
• Check related domains
• Investigate associated malware
```

The AI layer will eventually be implemented as a Python service.

---

# 10. Threat Intelligence Sources

We will integrate external sources gradually.

## Initial sources

### VirusTotal

Used for:

- IP reputation
- Domain reputation
- URL analysis
- File hash analysis

### AbuseIPDB

Used primarily for:

- IP reputation
- Abuse confidence
- Reports
- Historical observations

### AlienVault OTX

Used for:

- Threat sightings
- Pulses
- Related indicators
- Threat context

### NVD

Used for:

- CVE information
- CVSS
- Vulnerability descriptions
- Affected products

---

## Later sources

```text
Shodan
CISA
MITRE ATT&CK
```

Do not integrate everything simultaneously.

---

# 11. IOC Types

The platform should support:

```text
IPv4
IPv6
DOMAIN
URL
MD5
SHA1
SHA256
CVE
```

Example:

```text
8.8.8.8
→ IPv4
```

```text
example.com
→ DOMAIN
```

```text
https://example.com/login
→ URL
```

```text
44d88612fea8a8f36de82e1278abb02f
→ MD5
```

```text
CVE-2024-1234
→ CVE
```

---

# 12. IOC Processing Pipeline

Every IOC follows this process:

```text
                    INPUT
                      │
                      ▼
                IOC Detector
                      │
                      ▼
               IOC Normalizer
                      │
                      ▼
             Check MongoDB/Redis
                      │
             ┌────────┴────────┐
             │                 │
          Cached              New
             │                 │
             │                 ▼
             │        Threat Intelligence
             │                 │
             │       ┌─────────┼─────────┐
             │       ▼         ▼         ▼
             │      VT       AbuseIPDB   OTX
             │       │         │         │
             │       └─────────┼─────────┘
             │                 ▼
             │          Normalize Results
             │                 │
             │                 ▼
             │          Correlation Engine
             │                 │
             │        ┌────────┴────────┐
             │        ▼                 ▼
             │    Risk Scoring        MITRE
             │        │
             └────────┤
                      ▼
                 MongoDB
                      │
                      ▼
                 AI Summary
                      │
                      ▼
                 Final Report
                      │
                      ▼
                   React
```

---

# 13. Risk Scoring

We will initially use a transparent rule-based system.

Example:

| Factor | Maximum |
|---|---:|
| VirusTotal detections | 30 |
| AbuseIPDB reputation | 25 |
| Known malware | 20 |
| Threat actor association | 15 |
| Recent activity | 10 |
| **Total** | **100** |

Risk levels:

```text
0–20       INFORMATIONAL
21–40      LOW
41–60      MEDIUM
61–80      HIGH
81–100     CRITICAL
```

The exact weights can be changed after testing.

Important:

**The score is our platform's assessment, not an official score from any external service.**

---

# 14. Threat Correlation

This is one of the most important parts of the project.

Instead of displaying independent API results:

```text
VirusTotal = malicious
AbuseIPDB = high
OTX = sightings
```

we correlate them.

Example:

```text
                 IOC
                  │
        ┌─────────┼──────────┐
        ▼         ▼          ▼
      Malware   Actor      Domain
        │         │          │
        └─────────┼──────────┘
                  ▼
             MITRE ATT&CK
                  │
                  ▼
              Risk Score
```

The result should answer:

> Why is this IOC dangerous and what is it associated with?

---

# 15. MITRE ATT&CK

We will map relevant intelligence to MITRE ATT&CK techniques.

Example:

```text
PowerShell
→ T1059.001
```

```text
OS Credential Dumping
→ T1003
```

The UI will show:

```text
Execution
T1059.001 — PowerShell

Credential Access
T1003 — OS Credential Dumping
```

Techniques should be clickable and connected to the relevant malware/threat actor information.

---

# 16. Threat Actor Module

Threat actor profiles will contain:

```text
Name
Aliases
Threat Level
Description
Target Sectors
Known Campaigns
Associated Malware
Associated IOCs
MITRE Techniques
Timeline
```

Example:

```text
APT28

Threat Level: HIGH

Associated Malware:
...

Associated Techniques:
...

Associated IOCs:
...
```

---

# 17. Malware Module

Malware profiles will contain:

```text
Name
Family
Type
Severity
Description
First Seen
Last Seen
Associated IOCs
Associated Threat Actors
MITRE Techniques
Campaigns
```

Examples:

```text
Emotet
AgentTesla
Formbook
Remcos
```

---

# 18. CVE Module

CVE pages will show:

```text
CVE ID
CVSS Score
Severity
Description
Affected Products
References
Related Malware
Related Threat Actors
```

Example:

```text
CVE-2024-XXXX

CVSS: 9.8

CRITICAL

Description:
...

Affected Products:
...
```

---

# 19. Main Frontend Pages

The React frontend currently contains/should contain:

```text
/login

/dashboard

/ioc
/ioc/:id

/threat-actors
/threat-actors/:id

/malware
/malware/:id

/cves
/cves/:id

/mitre
/mitre/:id

/reports
/reports/:id

/timeline

/settings
```

---

# 20. Dashboard

The dashboard should remain intentionally clean.

Primary statistics:

```text
Total IOCs
High-Risk Threats
Malware Families
Threat Actors
```

Main sections:

```text
Recent Threat Analyses
Top Threats
Threat Activity
Latest Alerts
```

Do NOT overload the dashboard with dozens of statistics.

The dashboard answers:

> What is happening right now?

---

# 21. IOC Threat Report

The main investigation page should contain:

```text
IOC
Type
Risk Level
Threat Score
```

Then:

```text
VirusTotal
AbuseIPDB
OTX
Other Sources
```

Then:

```text
AI Threat Summary
```

Then:

```text
MITRE ATT&CK
```

Then:

```text
Related Malware
Related Threat Actors
Related Domains
Related CVEs
```

Then historical activity.

---

# 22. API Architecture

Base URL during development:

```text
http://localhost:5000/api
```

Main API groups:

```text
/api/auth
/api/ioc
/api/malware
/api/threat-actors
/api/cves
/api/mitre
/api/reports
/api/timeline
/api/dashboard
```

---

# 23. Important API Endpoints

## Health

```http
GET /api/health
```

## Authentication

```http
POST /api/auth/register
POST /api/auth/login
GET /api/auth/me
```

## IOC

```http
POST /api/ioc/analyze
GET /api/ioc
GET /api/ioc/:id
```

Example:

```http
POST /api/ioc/analyze
```

Request:

```json
{
  "value": "185.220.101.7"
}
```

Response:

```json
{
  "success": true,
  "data": {
    "ioc": {
      "value": "185.220.101.7",
      "type": "IPv4",
      "riskScore": 87,
      "riskLevel": "HIGH",
      "sources": {},
      "malware": [],
      "threatActors": [],
      "mitreTechniques": []
    }
  }
}
```

---

# 24. API Response Standard

Every API should use the same response structure.

Success:

```json
{
  "success": true,
  "data": {},
  "message": "Request successful"
}
```

Error:

```json
{
  "success": false,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Invalid IOC value"
  }
}
```

This is important because the frontend can handle every API consistently.

---

# 25. Database — IOC Document

Example:

```json
{
  "value": "185.220.101.7",
  "type": "IPv4",
  "normalizedValue": "185.220.101.7",

  "riskScore": 87,
  "riskLevel": "HIGH",

  "sources": {
    "virusTotal": {},
    "abuseIPDB": {},
    "otx": {}
  },

  "malware": [],
  "threatActors": [],
  "mitreTechniques": [],

  "firstSeen": "...",
  "lastSeen": "...",

  "analysisCount": 1,

  "createdAt": "...",
  "updatedAt": "..."
}
```

---

# 26. Backend Folder Structure

Recommended:

```text
backend/
│
├── src/
│   ├── config/
│   │   ├── database.ts
│   │   └── env.ts
│   │
│   ├── controllers/
│   │   ├── auth.controller.ts
│   │   └── ioc.controller.ts
│   │
│   ├── services/
│   │   ├── auth.service.ts
│   │   ├── ioc.service.ts
│   │   ├── correlation.service.ts
│   │   └── risk.service.ts
│   │
│   ├── integrations/
│   │   ├── virustotal/
│   │   ├── abuseipdb/
│   │   ├── otx/
│   │   ├── shodan/
│   │   ├── nvd/
│   │   └── mitre/
│   │
│   ├── models/
│   │   ├── User.ts
│   │   ├── IOC.ts
│   │   ├── Malware.ts
│   │   ├── ThreatActor.ts
│   │   ├── CVE.ts
│   │   └── ThreatReport.ts
│   │
│   ├── routes/
│   │   ├── auth.routes.ts
│   │   ├── ioc.routes.ts
│   │   ├── malware.routes.ts
│   │   ├── threatActor.routes.ts
│   │   ├── cve.routes.ts
│   │   └── mitre.routes.ts
│   │
│   ├── middleware/
│   ├── validators/
│   ├── utils/
│   └── types/
│
├── tests/
├── .env.example
├── package.json
└── README.md
```

---

# 27. Frontend Folder Structure

```text
frontend/
│
├── src/
│   ├── components/
│   │   ├── layout/
│   │   ├── dashboard/
│   │   ├── ioc/
│   │   ├── malware/
│   │   ├── threatActors/
│   │   ├── cves/
│   │   └── common/
│   │
│   ├── pages/
│   ├── services/
│   │   └── api.ts
│   │
│   ├── mock/
│   ├── types/
│   ├── hooks/
│   └── App.tsx
│
├── package.json
└── README.md
```

---

# 28. Git Workflow

Use:

```text
main
│
└── develop
      │
      ├── feature/frontend
      ├── feature/backend
      ├── feature/cti-engine
      └── feature/ai
```

Rules:

- Do not directly push unfinished work to `main`
- Create a feature branch
- Commit frequently
- Pull latest `develop` before starting work
- Create pull requests
- Review changes before merging

Commit examples:

```text
feat: add IOC detection
feat: add VirusTotal integration
feat: add threat scoring
fix: handle invalid domain input
feat: connect dashboard to API
```

---

# 29. Environment Variables

Never commit `.env`.

Example:

```env
NODE_ENV=development

PORT=5000

MONGODB_URI=

JWT_SECRET=
JWT_EXPIRES_IN=7d

FRONTEND_URL=http://localhost:5173

VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
OTX_API_KEY=
SHODAN_API_KEY=

AI_SERVICE_URL=
```

Everyone should have their own local `.env`.

Commit only:

```text
.env.example
```

---

# 30. Development Phases

## Phase 1 — Foundation

```text
Node.js
Express
TypeScript
MongoDB
Authentication
IOC model
IOC detector
Health API
```

Goal:

```text
React
 ↓
Node
 ↓
MongoDB
```

---

## Phase 2 — IOC Intelligence

```text
VirusTotal
AbuseIPDB
OTX
NVD
```

Goal:

```text
IOC
 ↓
Multiple intelligence sources
 ↓
Unified report
```

---

## Phase 3 — Cybersecurity Intelligence

```text
Threat Correlation
Risk Scoring
MITRE ATT&CK
Malware relationships
Threat Actor relationships
```

Goal:

```text
Raw intelligence
 ↓
Correlated intelligence
 ↓
Threat assessment
```

---

## Phase 4 — Advanced Infrastructure

```text
Redis
BullMQ
Socket.IO
Caching
Background jobs
Real-time analysis
```

---

## Phase 5 — AI

```text
Python
AI service
Threat summaries
Analyst recommendations
```

---

## Phase 6 — Advanced Modules

```text
Malware database
Threat actor database
CVE explorer
Timeline
Relationship graph
Analytics
Reports
```

---

## Phase 7 — Security & Deployment

```text
JWT
RBAC
Rate limiting
Input validation
Logging
Testing
Docker
Deployment
Documentation
```

---

# 31. Team Responsibilities

For a 3-person team:

## Person 1 — Frontend

Responsible for:

```text
React
UI/UX
Dashboard
IOC pages
Threat reports
Responsive design
API integration
Charts
```

## Person 2 — Backend

Responsible for:

```text
Node.js
Express
MongoDB
Authentication
REST API
Redis
Socket.IO
Database
Infrastructure
```

## Person 3 — Cybersecurity / CTI

Responsible for:

```text
IOC detection
Threat intelligence integrations
Threat correlation
Risk scoring
MITRE ATT&CK
Malware relationships
Threat actor relationships
AI integration
```

These responsibilities can overlap when integrating features.

---

# 32. Definition of a Complete IOC Investigation

An IOC investigation is considered complete when:

```text
✓ IOC accepted
✓ IOC type identified
✓ IOC normalized
✓ External intelligence collected
✓ Results normalized
✓ Results correlated
✓ Risk score calculated
✓ Risk level assigned
✓ Related malware identified
✓ Related threat actors identified
✓ MITRE techniques identified
✓ Investigation stored
✓ AI summary generated
✓ Frontend displays final report
```

---

# 33. Security Principles

This is a cybersecurity project, so security is part of the product.

Implement:

```text
Input validation
Rate limiting
Helmet
CORS
JWT
Password hashing
Role-based authorization
Secure environment variables
Structured logging
Error handling
```

Never:

```text
Store plaintext passwords
Expose API keys
Commit .env
Trust frontend validation
Return stack traces in production
```

---

# 34. Important Product Principle

The platform should NOT simply be:

```text
Frontend
 ↓
VirusTotal API
 ↓
Display result
```

That would basically be an API wrapper.

The actual value of our project is:

```text
Multiple Intelligence Sources
          ↓
Data Normalization
          ↓
Correlation
          ↓
Risk Scoring
          ↓
MITRE Mapping
          ↓
Relationships
          ↓
AI-Assisted Analysis
          ↓
Unified Threat Report
```

This is what makes it a **Cyber Threat Intelligence Platform**.

---

# 35. Current Status

```text
Frontend UI/UX       ✅ Completed
Frontend responsive  ✅ Completed

Backend              🔄 Starting
MongoDB              🔄 Starting
IOC engine           ⏳
VirusTotal           ⏳
AbuseIPDB            ⏳
OTX                  ⏳
NVD                  ⏳
MITRE                ⏳
Risk engine          ⏳
Correlation          ⏳
Redis                ⏳
Socket.IO            ⏳
AI service           ⏳
Authentication       ⏳
Deployment            ⏳
```

---

# 36. Immediate Development Goal

Do NOT attempt to build everything at once.

The first target is:

```text
               IOC SEARCH
                    │
                    ▼
             POST /api/ioc/analyze
                    │
                    ▼
              IOC DETECTOR
                    │
                    ▼
              VirusTotal
                    │
                    ▼
               AbuseIPDB
                    │
                    ▼
             NORMALIZE DATA
                    │
                    ▼
              RISK SCORE
                    │
                    ▼
               MongoDB
                    │
                    ▼
             THREAT REPORT
                    │
                    ▼
              REACT FRONTEND
```

Once this works reliably, expand the system.

---

# 37. Final Product Vision

The finished platform should allow an analyst to go from:

```text
"I found this suspicious IOC."
```

to:

```text
"What is it?"
       ↓
"Is it malicious?"
       ↓
"How dangerous is it?"
       ↓
"Where has it appeared?"
       ↓
"What malware is associated with it?"
       ↓
"Which threat actor is associated with it?"
       ↓
"Which MITRE techniques are involved?"
       ↓
"What should I investigate next?"
```

All from one platform.

---

# FINAL ARCHITECTURE

```text
                         ┌──────────────────────┐
                         │        USER          │
                         └──────────┬───────────┘
                                    │
                                    ▼
                         ┌──────────────────────┐
                         │   REACT + TYPESCRIPT │
                         │    SOC DASHBOARD     │
                         └──────────┬───────────┘
                                    │
                               REST / WS
                                    │
                                    ▼
                         ┌──────────────────────┐
                         │   NODE.JS + EXPRESS  │
                         │       BACKEND        │
                         └──────────┬───────────┘
                                    │
                 ┌──────────────────┼──────────────────┐
                 │                  │                  │
                 ▼                  ▼                  ▼
             MongoDB             Redis            CTI Engine
                                                        │
                             ┌──────────────────────────┼─────────────┐
                             │                          │             │
                             ▼                          ▼             ▼
                        VirusTotal                 AbuseIPDB        OTX
                             │                          │             │
                             └──────────────────────────┼─────────────┘
                                                        │
                                                        ▼
                                               Data Normalization
                                                        │
                                                        ▼
                                               Threat Correlation
                                                        │
                                      ┌─────────────────┴──────────────┐
                                      ▼                                ▼
                                 Risk Scoring                    MITRE ATT&CK
                                      │                                │
                                      └────────────────┬───────────────┘
                                                       ▼
                                               Threat Intelligence
                                                       │
                                                       ▼
                                                Python AI Service
                                                       │
                                                       ▼
                                               Threat Summary
                                                       │
                                                       ▼
                                                MongoDB / Redis
                                                       │
                                                       ▼
                                               Final Threat Report
                                                       │
                                                       ▼
                                                 React Dashboard
```

**This document is the common technical reference for the entire team. Any new feature should fit into this architecture rather than introducing a separate technology or architecture without discussion.**