
# Aegis VAPT — AI-Powered Vulnerability Assessment Platform

<p align="center">
  <img src="https://img.shields.io/badge/Project-Aegis%20VAPT-7C3AED?style=for-the-badge" />
  <img src="https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white" />
  <img src="https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB" />
  <img src="https://img.shields.io/badge/Node.js-339933?style=for-the-badge&logo=nodedotjs&logoColor=white" />
  <img src="https://img.shields.io/badge/AI-Google%20Gemini-4285F4?style=for-the-badge&logo=google&logoColor=white" />
</p>

## Overview

Aegis VAPT is an AI-assisted Vulnerability Assessment and Penetration Testing platform designed to organize authorized security assessments, discover assets, identify potential security weaknesses, analyse evidence and generate security reports.

The platform combines built-in security assessment engines with Google Gemini AI to support vulnerability analysis and remediation guidance.

It provides a centralized interface for managing assessments, monitoring scan progress, reviewing discovered assets and analysing security findings.

> **Project status:** Under active development. Detection capabilities depend on the implemented scanner modules, target configuration, available tools and collected evidence. This project does not guarantee detection of every vulnerability.

## Key Features

### 1. Network Security Assessment
- TCP port assessment.
- Service identification.
- Network exposure observations.
- Optional Nmap integration.
- Network assessment result management.

### 2. Asset Discovery
- Subdomain discovery within authorized scope.
- HTTP reachability checks.
- Web endpoint discovery.
- Directory and content discovery.
- Technology identification.
- Asset inventory management.

### 3. Web Application Security Assessment
- OWASP-oriented security checks.
- SQL injection indicators.
- Cross-site scripting indicators.
- Authentication and session security observations.
- Access-control observations.
- HTTP security header analysis.
- TLS and SSL configuration assessment.
- Security misconfiguration identification.

### 4. AI-Powered Security Analysis
- Google Gemini integration.
- AI-assisted finding explanations.
- Security impact analysis.
- Remediation recommendations.
- Vulnerability evidence interpretation.
- Knowledge-based security research.

### 5. Vulnerability Intelligence
- CVE-related intelligence.
- Component and version correlation.
- Vulnerability classification.
- Severity and confidence assessment.
- CWE references where supported by evidence.

### 6. Security Reporting
- PDF report generation.
- HTML report generation.
- Assessment summaries.
- Vulnerability details.
- Evidence and remediation information.
- Scan history and assessment records.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 19 |
| Programming Language | TypeScript |
| Backend | Node.js |
| Backend Framework | Express.js |
| Build Tool | Vite |
| Styling | Tailwind CSS |
| Database | SQLite |
| Database Library | better-sqlite3 |
| AI Integration | Google Gemini API |
| AI SDK | @google/genai |
| HTML Parsing | Cheerio |
| PDF Generation | PDFKit |
| Network Assessment | Built-in TCP checks |
| Optional Network Tool | Nmap |
| Optional Web Scanner | OWASP ZAP |
| Testing | Node.js Test Runner and tsx |

## Project Architecture

```text
VAPT-main/
│
├── backend/
│   ├── research/
│   └── scanners/
│       └── port_scanner.py
│
├── data/
│   └── aegis_vapt.db
│
├── server/
│   ├── scanners/
│   │   └── owasp/
│   │
│   ├── aiEngine.ts
│   ├── cveIntelligence.ts
│   ├── correlationEngine.ts
│   ├── coverageEngine.ts
│   ├── db.ts
│   ├── deepResearchEngine.ts
│   ├── errorLogger.ts
│   ├── geminiClient.ts
│   ├── knowledgeRag.ts
│   ├── orchestrator.ts
│   ├── pdfReport.ts
│   ├── htmlReport.ts
│   ├── security.ts
│   └── skillIngestion.ts
│
├── src/
│   ├── components/
│   ├── App.tsx
│   ├── api.ts
│   ├── main.tsx
│   └── types.ts
│
├── tests/
│
├── index.html
├── package.json
├── bun.lock
├── server.ts
├── tsconfig.json
├── vite.config.ts
├── .env.example
└── README.md
```

## Installation and Setup

### Prerequisites

Install the following:

- Node.js 22 or later recommended.
- npm or Bun.
- Git.
- Google Gemini API key for AI features.
- Nmap (optional).
- OWASP ZAP (optional).

Check installed versions:

```bash
node --version
npm --version
git --version
```

### Step 1: Clone the repository

```bash
git clone https://github.com/sagarhd2/YOUR_REPOSITORY.git
```

Move into the project directory:

```bash
cd YOUR_REPOSITORY
```

Replace `YOUR_REPOSITORY` with your actual GitHub repository name.

### Step 2: Install dependencies

Using npm:

```bash
npm install
```

Alternatively, using Bun:

```bash
bun install
```

Use one package manager consistently for your working copy.

### Step 3: Configure environment variables

Create your environment file.

Linux / Kali Linux:

```bash
cp .env.example .env
```

Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

Open `.env` and configure the required values.

Example:

```env
GEMINI_API_KEY=your_gemini_api_key
PORT=3000
HOST=0.0.0.0
AEGIS_DB_PATH=data/aegis_vapt.db

# Optional OWASP ZAP configuration
# ZAP_API_URL=http://127.0.0.1:8080
```

Never publish your API key or private environment file.

### Step 4: Start the application

```bash
npm run dev
```

Or:

```bash
bun run dev
```

Open your browser:

```text
http://localhost:3000
```

## Available Commands

| Command | Description |
|---|---|
| `npm install` | Install dependencies |
| `npm run dev` | Start development server |
| `npm run build` | Build frontend |
| `npm run preview` | Preview frontend build |
| `npm run lint` | Run configured TypeScript checks |
| `npm run start` | Start application server |

## Assessment Workflow

The general assessment workflow is:

```text
        Start
          |
          v
   Create Assessment
          |
          v
   Configure Target
          |
          v
   Validate Scope
          |
          v
   Select Scan Modules
          |
          v
   Start Assessment
          |
          v
   Asset Discovery
          |
          v
   Security Assessment
          |
          v
   Collect Evidence
          |
          v
   AI-Assisted Analysis
          |
          v
   Review Findings
          |
          v
   Generate Report
          |
          v
         End
```

## AI Integration

Aegis VAPT integrates Google Gemini to support security analysis.

The AI integration can assist with:

- Explaining security observations.
- Analysing collected evidence.
- Identifying possible vulnerability causes.
- Providing remediation recommendations.
- Summarising assessment results.
- Supporting security knowledge retrieval.

### Knowledge Base and RAG

The project includes a knowledge ingestion and retrieval component.

Its purpose is to collect relevant security reference material and retrieve useful information during AI analysis.

Important distinction:

**RAG is not model fine-tuning.**

The knowledge base provides reference material to Gemini during analysis. It does not automatically retrain Gemini or guarantee that the scanner can detect every vulnerability.

Imported security content should be treated as untrusted reference material and reviewed before use.

## Vulnerability Classification

The platform can organize findings using severity levels:

| Severity | Description |
|---|---|
| Critical | Extremely serious security exposure supported by evidence |
| High | Significant security risk |
| Medium | Moderate security weakness |
| Low | Lower-impact security issue |
| Informational | Security observation or recommendation |

Each finding should distinguish:

- Severity.
- Confidence.
- Validation status.
- Affected asset.
- Evidence.
- Security impact.
- Remediation.

A vulnerability should not be marked confirmed only because an AI model suggests it. Findings require supporting technical evidence.

## Database

Aegis VAPT uses SQLite for local application persistence.

Default database path:

```text
data/aegis_vapt.db
```

The database supports application data such as assessment records, findings, assets and execution information according to the implemented schema.

Back up the database before making major changes.

Do not commit databases containing sensitive assessment information.

## Testing

Run the TypeScript test suite:

```bash
node --import tsx --test tests/*.test.ts
```

Run the configured checks:

```bash
npm run lint
npm run build
```

Python test files may require additional Python dependencies. Inspect their imports before running them; there is no top-level `requirements.txt` in this repository.

### Recommended Local Testing Environment

Use deliberately vulnerable applications in a local environment for authorized security testing.

Examples:

- OWASP Juice Shop.
- DVWA.
- OWASP WebGoat.

Example local Juice Shop URL:

```text
http://127.0.0.1:3000
```

If the VAPT application and Juice Shop run in separate containers, configure the correct container hostname or host-gateway address rather than assuming localhost refers to both.

## Troubleshooting

### Application does not start

Check the Node.js version:

```bash
node --version
```

Reinstall dependencies if necessary:

```bash
npm install
```

### Gemini API is not responding

Check:

- Whether `GEMINI_API_KEY` is configured.
- Whether the API key is valid.
- Whether the selected Gemini model is available.
- Whether API quota or rate limits have been reached.
- Backend logs for errors.

### Port already in use

Try another port:

```bash
npm run dev -- --port 3001
```

Open:

```text
http://localhost:3001
```

### Nmap is unavailable

Check:

```bash
nmap --version
```

Nmap is optional for the basic built-in TCP assessment functionality.

### Database errors

Check the configured database path and filesystem permissions.

Back up existing database data before attempting database repairs or resets.

## Security and Responsible Use

This project is intended for educational purposes and authorized defensive security assessments.

- Only assess systems you own or have explicit permission to test.
- Keep all testing within the approved scope.
- Do not access private information.
- Do not disrupt services or systems.
- Protect API keys, credentials and assessment evidence.
- Review automated findings before making security decisions.
- Follow applicable laws and organizational testing policies.

## Current Limitations

- Automated assessment can produce false positives and false negatives.
- Some vulnerabilities require manual verification.
- Some security categories require authenticated testing or source-code review.
- CVE matches require reliable component and version evidence.
- AI-generated explanations can be incorrect.
- Optional tools may not be installed in every environment.
- The project does not claim complete vulnerability coverage or commercial scanner parity.

## Future Improvements

Potential development directions:

- Improved vulnerability verification.
- Expanded OWASP assessment coverage.
- Better endpoint and asset discovery.
- More reliable long-running scan execution.
- Improved evidence collection.
- Advanced vulnerability intelligence correlation.
- Improved AI-assisted analysis.
- More detailed security reports.
- Expanded automated testing and scan reliability.

## Developer

**Sagar H D**

- GitHub: https://github.com/sagarhd2
- LinkedIn: https://www.linkedin.com/in/sagar-h-d-320725332/

---

⭐ If you find this project interesting, consider starring the repository.

Contributions, suggestions and constructive feedback are welcome.
