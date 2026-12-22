# Runbook: AI scanners report 0 — silent fallback

The ML "zero-day" detector and its torch/transformers stack were removed
(ADR-013). What remains: the business-logic engine needs `scikit-learn`
(now in `requirements-base.txt`), and the LLM and auth scanners need no
ML libraries at all.

## TL;DR

- **Symptom:** Business Logic reports `0 findings` on repos that should
  have matches, and the UI shows the AI section as "completed" but empty.
- **Most likely cause:** `scikit-learn` failed to import. `server.py`
  catches the `ImportError` and skips the Business Logic analyser.
- **Fast fix:** `pip install -r requirements-base.txt` into the venv and
  restart the API.

## Detection

```bash
grep -E "Business Logic|LLM Security|Auth Scanner|not available" backend/backend.log | head -20
```

```text
[BAD]  ⚠️  Business Logic Analyzer not available: No module named 'sklearn'
```

## Diagnosis

```bash
cd backend && ./venv/bin/python -c "import sklearn; print('ok')"
```

## Fix

```bash
cd backend
source venv/bin/activate
pip install -r requirements-base.txt
lsof -ti:8000 | xargs kill -TERM
./start_servers.sh
```

If the dependency cannot be installed, disable the scanner so the UI does
not report a scan that did not run:

```bash
curl -X POST http://localhost:8000/api/settings/ai-scanners \
  -H "Authorization: Bearer $FORTKNOXX_TOKEN" -H 'Content-Type: application/json' \
  -d '{"enable_business_logic_scanner": false}'
```

## Verification

Run a scan against a repo with a known business-logic issue and check:

```bash
grep -E "Business Logic Scanner completed|LLM Security Scanner|Auth Scanner completed" \
  backend/backend.log | tail -10
```
