# AI Phishing Detection Platform

A full-stack cybersecurity application that detects malicious URLs and phishing emails in real-time using AI, threat intelligence APIs, and a risk scoring engine.

---

## Features

- **URL Scanner** - Analyzes URLs using VirusTotal, Google Safe Browsing, WHOIS, and pattern detection
- **Email Analyzer** - Detects phishing keywords, credential harvesting, and scam patterns
- **AI Threat Classification** - Gemini AI provides intelligent explanations for flagged content
- **Risk Scoring Engine** - Weighted scoring system combining multiple threat signals
- **JWT Authentication** - Secure access with role-based access control (Admin, Analyst, User)
- **Analytics Dashboard** - Real-time charts and statistics using Recharts
- **Report Generation** - Export PDF threat reports for documentation
- **Scan History** - Track and search previous scans

---

## Tech Stack

| Layer | Technology |
|-------|------------|
| Frontend | Next.js 15, TypeScript, Tailwind CSS, Recharts |
| Backend | FastAPI, Python, SQLAlchemy, Alembic |
| Database | PostgreSQL, Redis |
| Authentication | JWT, bcrypt |
| AI Integration | Gemini API |
| Security APIs | VirusTotal, Google Safe Browsing |
| Deployment | Docker, Docker Compose |

---

## Architecture

```
┌──────────────────────┐
│      Frontend        │
│   Next.js + Tailwind │
└──────────┬───────────┘
           │ REST API
           ▼
┌──────────────────────┐
│       FastAPI        │
│   Python Backend     │
└──────────┬───────────┘
           │
   ┌───────┼───────┐
   ▼       ▼       ▼
 Auth   Detection  Reports
        Engine    Service
   │       │       │
   ▼       ▼       ▼
PostgreSQL Redis  External APIs
                     │
         ┌───────────┼───────────┐
         ▼           ▼           ▼
    VirusTotal  Safe Browsing  Gemini AI
```

---

## Getting Started

### Prerequisites

- Docker & Docker Compose
- Node.js 18+ (for local development)
- Python 3.11+ (for local development)

### Installation

1. Clone the repository:
```bash
git clone https://github.com/yourusername/phishing-detection.git
cd phishing-detection
```

2. Create environment files:
```bash
cp backend/.env.example backend/.env
```

3. Add your API keys to `backend/.env`:
```
VIRUSTOTAL_API_KEY=your_key_here
SAFE_BROWSING_API_KEY=your_key_here
GEMINI_API_KEY=your_key_here
```

4. Start the application:
```bash
docker-compose up -d
```

5. Access the application:
- Frontend: http://localhost:3000
- Backend API: http://localhost:8000
- API Docs: http://localhost:8000/docs

---

## API Endpoints

### Authentication
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/register` | Register new user |
| POST | `/api/auth/login` | Login user |
| GET | `/api/auth/profile` | Get user profile |

### URL Scanner
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/scan/url` | Scan a URL |
| GET | `/api/scan/url/history` | Get scan history |
| GET | `/api/scan/url/{id}` | Get scan by ID |

### Email Scanner
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/scan/email` | Analyze email content |
| GET | `/api/scan/email/history` | Get email scan history |

### Reports & Dashboard
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/reports` | Get all reports |
| POST | `/api/reports/generate` | Generate new report |
| GET | `/api/dashboard/stats` | Get dashboard statistics |

---

## Risk Scoring

| Rule | Score |
|------|-------|
| VirusTotal Detection | +40 |
| Google Safe Browsing | +30 |
| Domain Age < 30 Days | +15 |
| Suspicious TLD | +10 |
| Phishing Keywords | +10 |

**Score Ranges:**
- 0-30: Safe
- 31-60: Suspicious
- 61-100: Phishing

---

## Project Structure

```
phishing_detection/
├── backend/
│   ├── app/
│   │   ├── api/           # API routes
│   │   ├── core/          # Config, security, database
│   │   ├── models/        # SQLAlchemy models
│   │   ├── schemas/       # Pydantic schemas
│   │   ├── services/      # Business logic
│   │   └── main.py        # FastAPI app
│   ├── alembic/           # Database migrations
│   ├── tests/
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── app/               # Next.js pages
│   ├── components/        # React components
│   ├── services/          # API client
│   ├── Dockerfile
│   └── package.json
├── docker-compose.yml
└── README.md
```

---

## Security Features

- Password hashing with bcrypt
- JWT token authentication
- Role-based access control
- Rate limiting
- CORS protection
- Parameterized database queries

---

## License

MIT
