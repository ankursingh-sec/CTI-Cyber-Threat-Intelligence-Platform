# VirusTotal API v3 Integration Documentation

This document describes the design, configuration, scoring, and testing procedures for the real VirusTotal API v3 integration in **Project CTI**.

---

## 1. Environment Configuration

To enable real VirusTotal intelligence lookups, add your VirusTotal API key to `backend/.env`:

```env
VIRUSTOTAL_API_KEY=your_real_virustotal_api_key_here
```

- **Security Constraint**: `VIRUSTOTAL_API_KEY` is loaded strictly on the Node.js backend. It is **never** exposed to the React frontend or logged in HTTP request logs.
- **Missing API Key Handling**: If `VIRUSTOTAL_API_KEY` is omitted or empty, VirusTotal lookups return a status of `UNAUTHORIZED` (`VirusTotal API key is not configured`) without crashing the application pipeline.

---

## 2. Supported Indicator Types & VirusTotal Endpoints

VirusTotal API v3 endpoints are mapped based on the detected IOC type:

| IOC Type | VirusTotal Endpoint | URL Format |
| :--- | :--- | :--- |
| `IPv4` | `GET /api/v3/ip_addresses/{ip}` | `https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8` |
| `IPv6` | `GET /api/v3/ip_addresses/{ip}` | `https://www.virustotal.com/api/v3/ip_addresses/2001:4860:4860::8888` |
| `DOMAIN` | `GET /api/v3/domains/{domain}` | `https://www.virustotal.com/api/v3/domains/example.com` |
| `URL` | `GET /api/v3/urls/{url_id}` | `https://www.virustotal.com/api/v3/urls/{url_id}` *(Base64 URL-safe identifier)* |
| `MD5` | `GET /api/v3/files/{hash}` | `https://www.virustotal.com/api/v3/files/{md5_hash}` |
| `SHA1` | `GET /api/v3/files/{hash}` | `https://www.virustotal.com/api/v3/files/{sha1_hash}` |
| `SHA256` | `GET /api/v3/files/{hash}` | `https://www.virustotal.com/api/v3/files/{sha256_hash}` |
| `CVE` | *Not Applicable* | Returns `status: "NOT_APPLICABLE"` |

---

## 3. Normalized Response Structure

VirusTotal v3 API responses are normalized before being stored in PostgreSQL (`sources.virusTotal`):

```json
{
  "virusTotal": {
    "source": "VirusTotal",
    "status": "SUCCESS",
    "analyzedAt": "2026-09-01T12:00:00.000Z",
    "detections": 3,
    "total": 92,
    "malicious": 3,
    "suspicious": 0,
    "harmless": 70,
    "undetected": 19,
    "reputation": -5,
    "country": "US",
    "lastAnalysisDate": "2026-09-01T10:00:00.000Z",
    "maliciousNames": ["Trojan.Win32.Generic", "Malware.Agent"],
    "categories": ["malicious site"]
  }
}
```

### Source Status Codes (`VTSourceStatus`)
- `SUCCESS`: Valid response received from VirusTotal API.
- `NOT_FOUND`: Indicator not found in VirusTotal database (HTTP 404).
- `NOT_APPLICABLE`: Indicator type not supported by VirusTotal (e.g. CVE).
- `UNAUTHORIZED`: Missing or invalid API key (HTTP 401).
- `FORBIDDEN`: Access forbidden by VirusTotal (HTTP 403).
- `RATE_LIMITED`: API quota exceeded (HTTP 429).
- `TIMEOUT`: Request exceeded 10,000ms timeout threshold.
- `UNAVAILABLE`: VirusTotal API service error or network unreachable (HTTP 5xx / DNS error).

---

## 4. Cache & Freshness Mechanism

To avoid unnecessary API calls and preserve rate limits:
- **Freshness Window**: 24 Hours (86,400,000 ms).
- **Behavior**: When an existing IOC record is re-analyzed via `POST /api/ioc/analyze`, the system checks `sources.virusTotal.analyzedAt`. If the cached result is less than 24 hours old and has `status === "SUCCESS"`, the system reuses the cached intelligence, increments `analysisCount`, and updates `lastSeen`.

---

## 5. Initial VirusTotal Risk Scoring Formula

Located in [`backend/src/utils/riskScorer.ts`](file:///c:/Users/Ankur/OneDrive/Documents/Project%20CTI/backend/src/utils/riskScorer.ts):

1. If `status !== "SUCCESS"` or `total == 0`:
   - `riskScore`: `0`, `riskLevel`: `"UNKNOWN"`
2. If `malicious == 0` and `suspicious == 0`:
   - `riskScore`: `0`, `riskLevel`: `"LOW"`
3. Otherwise:
   - `weightedRatio = (malicious + 0.5 * suspicious) / total`
   - `riskScore = Math.min(100, Math.round(weightedRatio * 85 + Math.min(malicious, 10) * 1.5))`
   - `riskLevel`:
     - `>= 75`: `"CRITICAL"`
     - `>= 50`: `"HIGH"`
     - `>= 25`: `"MEDIUM"`
     - `< 25`: `"LOW"`

---

## 6. How to Manually Test Real VirusTotal Intelligence

1. Obtain a VirusTotal API key from [virustotal.com](https://www.virustotal.com).
2. Set key in `backend/.env`:
   ```env
   VIRUSTOTAL_API_KEY=your_real_key_here
   ```
3. Start backend:
   ```bash
   cd backend
   npm run dev
   ```
4. Analyze an indicator via PowerShell:
   ```powershell
   Invoke-RestMethod -Uri "http://localhost:5000/api/ioc/analyze" -Method POST -ContentType "application/json" -Body '{"value":"8.8.8.8"}' | ConvertTo-Json -Depth 10
   ```
5. Check `data.ioc.sources.virusTotal` to verify real detections, engine stats, and calculated risk score.
