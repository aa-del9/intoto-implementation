@echo off
REM ============================================
REM Generate RSA Key Pairs for In-Toto Demo
REM Windows Batch Script
REM ============================================

echo.
echo ╔══════════════════════════════════════════════════════════════╗
echo ║     Generating RSA Key Pairs for In-Toto                     ║
echo ╚══════════════════════════════════════════════════════════════╝
echo.

REM Check if OpenSSL is available
where openssl >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo ERROR: OpenSSL is not installed or not in PATH.
    echo.
    echo You can install OpenSSL in several ways:
    echo   1. Install Git for Windows (includes OpenSSL)
    echo   2. Install OpenSSL from https://slproweb.com/products/Win32OpenSSL.html
    echo   3. Use WSL (Windows Subsystem for Linux)
    echo.
    echo Or use the web dashboard to generate keys (if OpenSSL is available there)
    pause
    exit /b 1
)

REM Create keys directory
if not exist "keys" mkdir keys

REM Generate Owner keys (Root of Trust)
echo Generating Owner keys (Root of Trust)...
openssl genrsa -out keys\owner 2048
openssl rsa -in keys\owner -pubout -out keys\owner.pub
echo   ✓ Owner keys generated

REM Generate Build keys
echo Generating Build keys...
openssl genrsa -out keys\build 2048
openssl rsa -in keys\build -pubout -out keys\build.pub
echo   ✓ Build keys generated

REM Generate Test keys
echo Generating Test keys...
openssl genrsa -out keys\test 2048
openssl rsa -in keys\test -pubout -out keys\test.pub
echo   ✓ Test keys generated

REM Generate Package keys
echo Generating Package keys...
openssl genrsa -out keys\package 2048
openssl rsa -in keys\package -pubout -out keys\package.pub
echo   ✓ Package keys generated

echo.
echo ╔══════════════════════════════════════════════════════════════╗
echo ║     All keys generated successfully!                         ║
echo ║     Keys are stored in the 'keys' directory.                 ║
echo ╚══════════════════════════════════════════════════════════════╝
echo.

pause
