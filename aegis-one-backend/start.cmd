@echo off
rem Starts AEGIS ONE with Docker Desktop. The first start makes .env with random secrets and takes several minutes.
cd /d "%~dp0"
if not exist ..\aegis-one-frontend (echo The folder aegis-one-frontend must be next to this one. & pause & exit /b 1)
docker info >nul 2>nul || (echo Docker is not running. Start Docker Desktop, wait until it is ready, and try again. & pause & exit /b 1)
if not exist .env powershell -NoProfile -ExecutionPolicy Bypass -Command "$r=[Security.Cryptography.RandomNumberGenerator]::Create(); $l=Get-Content .env.example | ForEach-Object { ($_ -replace '\s*#.*','') } | Where-Object { $_ }; foreach($k in 'POSTGRES_PASSWORD','OWNER_DB_PASSWORD','APP_DB_PASSWORD','DETECT_DB_PASSWORD','CORE_REDIS_PASSWORD','WORKER_REDIS_PASSWORD','SCANNER_REDIS_PASSWORD','CLOUD_REDIS_PASSWORD','JWT_SECRET','ENCRYPTION_KEY','SCAN_SIGNING_KEY','CLOUD_SIGNING_KEY','INTERNAL_TOKEN','GRAFANA_PASSWORD'){ $b=New-Object byte[] 32; $r.GetBytes($b); $l+=$k+'='+(-join($b | ForEach-Object { $_.ToString('x2') })) }; [IO.File]::WriteAllLines((Join-Path (Get-Location) '.env'), $l)" || (echo .env could not be written. & pause & exit /b 1)
docker compose --profile mail up -d --build || (echo Something failed. See the messages above. & pause & exit /b 1)
echo.
echo AEGIS ONE is starting at http://localhost:8088
echo Mails such as the sign-up link arrive at http://localhost:8026
start "" http://localhost:8088
pause
