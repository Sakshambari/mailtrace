# MailTrace AI

![CI](https://github.com/Sakshambari/mailtrace/actions/workflows/ci.yml/badge.svg)

Email forensics tool: upload an `.eml` file or paste the raw source of a suspicious email and get a trace report.

## What it checks

- SPF, DKIM, DMARC and mismatched sender headers
- Content threats, using keyword heuristics, with an optional Google Gemini classifier
- Sender IP location (via ip-api.com); IP risk is a simple prototype rule based on address ranges
- Domain DNS records and lookalike brand domains, with optional VirusTotal lookup

## Tech stack

FastAPI, React, TypeScript, Vite, Tailwind CSS, PostgreSQL, Neo4j, Docker Compose

## Run it

With Docker:

```bash
docker compose up --build
```

Without Docker (run from the repository root; the databases are optional):

```bash
pip install -r backend/requirements.txt
uvicorn backend.main:app --reload
```

```bash
cd frontend
npm install
npm run dev
```

See the [user guide](user_guide.md) for how to use the app.

## Status

A prototype. The reputation scores are not a substitute for a real threat-intelligence service.
