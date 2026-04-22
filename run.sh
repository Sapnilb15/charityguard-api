#!/bin/bash
echo "Installing dependencies..."
pip install -r requirements.txt -q
echo ""
echo "Starting CharityGuard..."
echo "Open http://localhost:8000 in your browser"
echo ""
cd "$(dirname "$0")"
uvicorn main:app --host 0.0.0.0 --port 8000 --reload