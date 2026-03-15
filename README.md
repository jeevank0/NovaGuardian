# NovaGuardian

NovaGuardian is a lightweight scam-detection app that helps you quickly assess whether a message (or a screenshot of a message) looks like a scam.

It’s built around an “agent pipeline” on the backend (FastAPI + Amazon Nova via AWS Bedrock) and a simple React-in-the-browser frontend.

## What it does

- Analyzes text messages, emails, and arbitrary text.
- Analyzes screenshots/images by running OCR first, then sending extracted text through the same scam analysis.
- Returns an explainable result: scam type, risk score, confidence, signals, explanation, and recommended actions.
- Adds structured “scam intelligence” (target + attack method + threat level).
- Detects repeated scam patterns using a small local memory file.

## How the backend thinks (agent pipeline)

The flow is intentionally simple and easy to demo:

1. **Input Agent** - cleans/normalizes input and extracts basic info (like URLs)
2. **Threat Detection Agent** — calls Amazon Nova (Bedrock) for scam classification
3. **Evidence Analysis Agent** — collects “signals” that explain _why_ something is suspicious
4. **Decision Agent** — produces a final risk score + risk level
5. **Response Agent** — formats a user-friendly explanation + recommended actions

The API also returns a human-readable pipeline list as `agent_pipeline` so the frontend can visualize the workflow.

## Project structure

```text
novaguardian/
   backend/
      main.py
      agents/
         input_agent.py
         threat_agent.py
         evidence_agent.py
         decision_agent.py
         response_agent.py
      models/
         schema.py
      services/
         nova_service.py
      utils/
         preprocessing.py
         ocr_utils.py
         scam_memory.py
   frontend/
      index.html
      app.js
      components/
         result-card.js
   requirements.txt
   README.md
```

## Quickstart

### 1) Backend (FastAPI)

Prereqs:

- Python 3.10+ (venv recommended)
- AWS credentials with Bedrock access
- Access to an Amazon Nova model in your region

Install deps:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Run the API:

```bash
uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000
```

Open docs:

- http://127.0.0.1:8000/docs

Optional environment variables:

```bash
export AWS_REGION=us-east-1
export NOVA_MODEL_ID=amazon.nova-lite-v1:0
```

### 2) Frontend

This frontend is plain HTML + React via CDN. The easiest way is to serve it locally:

```bash
cd frontend
python3 -m http.server 5500
```

Then open:

- http://127.0.0.1:5500

## OCR (for screenshot/image analysis)

The backend uses `pytesseract` + `Pillow`, but **you must also have the Tesseract binary installed**.

On macOS:

```bash
brew install tesseract
```

If OCR can’t extract any text from an uploaded image, the API returns HTTP 400.

## API endpoints

### POST /analyze-message

Analyzes a text message (JSON body).

Example request:

```json
{
  "content": "Your account is suspended. Verify now at https://example.com",
  "sender": "+1 555-1111",
  "platform": "sms"
}
```

### POST /analyze-image

Analyzes a screenshot/image via OCR first.

- Content-Type: `multipart/form-data`
- Field: `file`

## Response format (core fields)

These fields are always returned by the service (additional fields may also be included):

```json
{
  "model_used": "amazon.nova-lite-v1:0",
  "scam_type": "phishing",
  "risk_score": 85,
  "confidence": 95,
  "signals": ["urgent_language", "clickable_link"],
  "explanation": "...",
  "recommended_action": ["..."],
  "agent_pipeline": [
    "Input Agent",
    "Threat Detection Agent",
    "Evidence Analysis Agent",
    "Decision Agent",
    "Response Agent"
  ],
  "scam_intelligence": {
    "target": "bank_credentials",
    "attack_method": "malicious_link",
    "threat_level": "HIGH"
  },
  "pattern_match": {
    "similar_scam_detected": true,
    "previous_occurrences": 3
  }
}
```

Notes:

- `confidence` is derived from the risk score (simple, stable, and easy to interpret).
- `pattern_match` uses a small local JSON file (`backend/utils/scam_memory.json`) and a basic similarity check.
- If Bedrock is unavailable, the backend falls back to local heuristics so the API still responds.

## Troubleshooting

- **Getting `ModuleNotFoundError`**: make sure your venv is active and you installed `requirements.txt`.
- **OCR returns empty**: confirm `tesseract --version` works and your screenshot is readable.
- **Bedrock errors**: double-check AWS credentials, region, and Nova model access.
