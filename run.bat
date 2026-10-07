@echo off
:: =============================================================================
:: OmniSink -- Windows build & run script
:: =============================================================================
:: Usage:
::   run.bat                          (compile & run, falls back to port 5353)
::   run.bat --dns-port 5353 --web-port 8080
::   run.bat --upstream 9.9.9.9
::
:: NOTE: To bind to port 53 on Windows you must run this script as Administrator.
::       Right-click > "Run as administrator" or launch from an elevated terminal.
:: =============================================================================

setlocal enabledelayedexpansion
title OmniSink Gateway

:: -- Banner ------------------------------------------------------------------
echo.
echo   OOOO  MM MM NN  NN II  SSSS  II NN  NN KK  KK
echo  OO  OO MMM MMM NNN NN II SS     II NNN NN KK KK
echo  OO  OO MM M MM NN NNN II  SSSS  II NN NNN KKKK
echo  OO  OO MM   MM NN  NN II    SS II NN  NN KK KK
echo   OOOO  MM   MM NN  NN II SSSS  II NN  NN KK  KK
echo.
echo  Policy-Driven DNS Sinkhole ^& Network Security Gateway v1.0.0
echo  ---------------------------------------------------------------
echo.

:: -- Check Java ---------------------------------------------------------------
where java >nul 2>&1
if errorlevel 1 (
    echo [ERROR] 'java' not found on PATH.
    echo         Please install JDK 17+ from https://adoptium.net and add it to PATH.
    pause
    exit /b 1
)

where javac >nul 2>&1
if errorlevel 1 (
    echo [ERROR] 'javac' not found on PATH.
    echo         Please install the full JDK 17+ - not just the JRE.
    pause
    exit /b 1
)

for /f "tokens=3" %%v in ('java -version 2^>^&1 ^| findstr /i "version"') do (
    set "JAVA_VERSION=%%v"
)
echo [OK] Java found: !JAVA_VERSION!
echo.

:: -- Directories --------------------------------------------------------------
set "SCRIPT_DIR=%~dp0"
set "SRC_DIR=%SCRIPT_DIR%src\main\java"
set "RES_DIR=%SCRIPT_DIR%src\main\resources"
set "OUT_DIR=%SCRIPT_DIR%target\classes"
set "LISTS_DIR=%SCRIPT_DIR%lists"

if not exist "%OUT_DIR%"   mkdir "%OUT_DIR%"
if not exist "%LISTS_DIR%" mkdir "%LISTS_DIR%"

:: -- Collect source files -----------------------------------------------------
echo [Build] Collecting Java source files...
set "SOURCES_FILE=%TEMP%\omnisink_sources.txt"
if exist "%SOURCES_FILE%" del "%SOURCES_FILE%"

for /r "%SRC_DIR%" %%f in (*.java) do (
    echo %%f>> "%SOURCES_FILE%"
)

set /a SRC_COUNT=0
for /f %%c in ('type "%SOURCES_FILE%" ^| find /c /v ""') do set SRC_COUNT=%%c

if !SRC_COUNT! == 0 (
    echo [ERROR] No .java source files found in %SRC_DIR%
    del "%SOURCES_FILE%"
    pause
    exit /b 1
)
echo [Build] Found !SRC_COUNT! source file(s).

:: -- Compile -------------------------------------------------------------------
echo [Build] Compiling with javac (Java 17)...
javac ^
    --release 17 ^
    -d "%OUT_DIR%" ^
    @"%SOURCES_FILE%"

if errorlevel 1 (
    echo.
    echo [ERROR] Compilation failed. Check the errors above.
    del "%SOURCES_FILE%"
    pause
    exit /b 1
)

del "%SOURCES_FILE%"
echo [Build] Compilation successful. Classes in: target\classes
echo.

:: -- Copy resources ------------------------------------------------------------
echo [Build] Copying web resources...
if exist "%RES_DIR%" (
    xcopy /E /I /Y /Q "%RES_DIR%\*" "%OUT_DIR%\" >nul 2>&1
    echo [Build] Resources copied to target\classes.
)
echo.

:: -- Port 53 notice ------------------------------------------------------------
echo [NOTE] On Windows, binding to UDP port 53 requires:
echo        1. Running this script as Administrator, AND
echo        2. Stopping the Windows DNS Client service - if active:
echo              sc stop "Dnscache"
echo        OmniSink will automatically fall back to port 5353 if port 53 is unavailable.
echo.

:: -- Upstream default (Safe argument check) ----------------------------------
set "DEFAULT_UPSTREAM=--upstream 1.1.1.3"
if not "%*"=="" (
    echo "%*" | findstr /i /c:"--upstream" >nul 2>&1
    if not errorlevel 1 (
        set "DEFAULT_UPSTREAM="
    )
)

:: -- Run -----------------------------------------------------------------------
echo [Run] Starting OmniSink...
echo       Dashboard -^> http://localhost:8080
echo.
cd /d "%SCRIPT_DIR%"

java ^
    -cp "%OUT_DIR%" ^
    com.omnisink.Main ^
    !DEFAULT_UPSTREAM! ^
    %*

if errorlevel 1 (
    echo.
    echo [ERROR] OmniSink exited with an error [code %errorlevel%].
    pause
)

endlocal