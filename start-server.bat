@echo off
REM ============================================
REM In-Toto Supply Chain Security Dashboard
REM Start Script for Windows
REM ============================================

echo.
echo ╔══════════════════════════════════════════════════════════════╗
echo ║     In-Toto Supply Chain Security Dashboard                  ║
echo ╠══════════════════════════════════════════════════════════════╣
echo ║  Starting the web server...                                  ║
echo ╚══════════════════════════════════════════════════════════════╝
echo.

REM Check if Go is installed
where go >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo ERROR: Go is not installed or not in PATH.
    echo Please install Go from https://golang.org/dl/
    pause
    exit /b 1
)

REM Create necessary directories
if not exist "artifacts" mkdir artifacts
if not exist "metadata" mkdir metadata
if not exist "keys" mkdir keys

REM Download dependencies if needed
echo Checking dependencies...
go mod tidy

REM Build and run the server
echo Building and starting server...
go run ./cmd/server

pause
