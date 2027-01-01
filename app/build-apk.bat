@echo off
chcp 65001 >nul
set ROOT=%~dp0
cd /d "%ROOT%"
echo [1/4] Installing Capacitor dependencies ...
call npm install
if errorlevel 1 goto :err
echo [2/4] Building Android Web bundle ...
call npm run build:web
if errorlevel 1 goto :err
if not exist "%ROOT%android" (
  echo [3/4] Adding Android platform ...
  call npx cap add android
  if errorlevel 1 goto :err
) else (
  echo [3/4] Android platform already exists
)
echo [4/4] Syncing and building debug APK ...
call npx cap sync android
if errorlevel 1 goto :err
cd /d "%ROOT%android"
call gradlew.bat assembleDebug
if errorlevel 1 goto :err
echo.
echo SUCCESS: APK at %ROOT%android\app\build\outputs\apk\debug\app-debug.apk
echo Install on phone: adb install -r "%ROOT%android\app\build\outputs\apk\debug\app-debug.apk"
goto :eof
:err
echo FAILED. Please check Java JDK 17+ and Android SDK are installed.
exit /b 1
