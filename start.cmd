@echo off
title Checkup
cd /d "%~dp0"
where node >nul 2>nul || (echo Checkup needs Node.js 24 or newer from https://nodejs.org & pause & exit /b 1)
if not exist node_modules\playwright-core call npm install --no-fund --no-audit
node server.js
if errorlevel 1 pause
