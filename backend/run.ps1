# CyberBrain IDS Backend Startup
Set-Location $PSScriptRoot

if (-not (Test-Path ".venv")) {
    python -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt
} else {
    .\.venv\Scripts\Activate.ps1
}

if (-not (Test-Path "data\models/random_forest.pkl")) {
    Write-Host "Training ML model..."
    python -m app.detection.train
}

if (-not (Test-Path "data/chroma/tfidf_vectorizer.pkl")) {
    Write-Host "Building RAG index..."
    python scripts/index_rag.py
}

Write-Host "Starting CyberBrain IDS API on http://localhost:8000"
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
