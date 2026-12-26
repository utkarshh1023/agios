@echo off
rem Starts the AEGIS ONE console on sample data. Needs Node.js 22 or newer.
cd /d "%~dp0"
where node >nul 2>nul || (echo Please install Node.js 22 from https://nodejs.org and try again. & pause & exit /b 1)
if not exist node_modules call npm ci || (echo The installation failed. See the messages above. & pause & exit /b 1)
start "" http://localhost:5188
call npm run demo -- --port 5188 --strictPort
pause
