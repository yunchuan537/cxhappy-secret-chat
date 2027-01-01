#!/bin/bash
# 创想.密聊 · App 构件自动构建（JDK17 + Android SDK 下载 + Capacitor + Gradle）
set -x
ROOT=/c/Users/Administrator/WorkBuddy/2027-01-01-11-44-09/cxk
SDK=/c/Users/Administrator/android-sdk
cd "$ROOT/app" || exit 1

echo "== 1. npm install =="
npm install --no-audit --no-fund 2>&1 | tail -3

echo "== 2. JDK 17 =="
if [ ! -d /c/Users/Administrator/jdk17 ]; then
  curl -L -sS -o /tmp/jdk17.zip 'https://api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jdk/hotspot/normal/eclipse?project=jdk' || exit 1
  unzip -q -o /tmp/jdk17.zip -d /c/Users/Administrator
  mv /c/Users/Administrator/jdk-17* /c/Users/Administrator/jdk17
fi
export JAVA_HOME="C:\\Users\\Administrator\\jdk17"
export PATH="/c/Users/Administrator/jdk17/bin:$PATH"

echo "== 3. Android SDK cmdline-tools =="
mkdir -p "$SDK/cmdline-tools"
if [ ! -d "$SDK/cmdline-tools/latest" ]; then
  curl -L -sS -o /tmp/cmdtools.zip https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip || exit 1
  unzip -q -o /tmp/cmdtools.zip -d "$SDK/cmdline-tools"
  mv "$SDK/cmdline-tools/cmdline-tools" "$SDK/cmdline-tools/latest"
fi

echo "== 4. 接受许可并安装组件 =="
for i in 1 2 3 4 5 6 7 8 9 10; do echo y; done | cmd //c "$SDK\\cmdline-tools\\latest\\bin\\sdkmanager.bat --licenses" 2>&1 | tail -3
cmd //c "$SDK\\cmdline-tools\\latest\\bin\\sdkmanager.bat platform-tools platforms android-34 build-tools 34.0.0" 2>&1 | tail -3 || true
export ANDROID_HOME="C:\\Users\\Administrator\\android-sdk"

echo "== 5. Capacitor 工程 =="
node build_web.mjs
[ -d android ] || npx cap add android
npx cap sync android 2>&1 | tail -3

echo "== 6. Gradle assembleDebug =="
cd android || exit 1
cmd //c "gradlew.bat assembleDebug --no-daemon" 2>&1 | tail -8
ls -la app/build/outputs/apk/debug/
