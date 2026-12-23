@echo off
title SentinelAI — Real-Time Cyber Threat Detection Platform
echo Starting SentinelAI Backend (FastAPI + ML + WebSocket)...
start "SentinelAI Backend" cmd /k "cd /d %~dp0backend && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"

timeout /t 2 /nobreak >nul

echo Starting SentinelAI Frontend (React + Vite + Chart.js)...
start "SentinelAI Frontend" cmd /k "cd /d %~dp0frontend && npm run dev"

echo.
echo SentinelAI is starting!
echo   Dashboard : http://localhost:5173
echo   API Docs  : http://127.0.0.1:8000/docs
echo.
pause
