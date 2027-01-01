#!/bin/bash
# 创想.密聊 · App 构件自动构建 v2（国内镜像加速）
set -x
ROOT=/c/Users/Administrator/WorkBuddy/2027-01-01-11-44-09/cxk
SDK=/c/Users/Administrator/android-sdk
cd "$ROOT/app" || exit 1

echo "== 1. JDK 17（清华镜像） =="
if [ ! -d /c/Users/Administrator/jdk17 ]; then
  curl -L --fail -o /tmp/jdk17.zip "https://mirrors.tuna.tsinghua.edu.cn/Adoptium/17/jdk/x64/windows/OpenJDK17U-jdk_x64_windows_hotspot_17.0.21.1_2.zip" || exit 1
  unzip -q -o /tmp/jdk17.zip -d /c/Users/Administrator
  mv /c/Users/Administrator/jdk-17* /c/Users/Administrator/jdk17
  rm -f /tmp/jdk17.zip
fi
export JAVA_HOME="C:\\Users\\Administrator\\jdk17"
export PATH="/c/Users/Administrator/jdk17/bin:$PATH"

echo "== 2. Android SDK cmdline-tools =="
mkdir -p "$SDK/cmdline-tools"
if [ ! -d "$SDK/cmdline-tools/latest" ]; then
  curl -L --fail -o /tmp/cmdtools.zip https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip || exit 1
  unzip -q -o /tmp/cmdtools.zip -d "$SDK/cmdline-tools"
  mv "$SDK/cmdline-tools/cmdline-tools" "$SDK/cmdline-tools/latest"
  rm -f /tmp/cmdtools.zip
fi

echo "== 3. 接受许可并安装组件 =="
for i in 1 2 3 4 5 6 7 8 9 10; do echo y; done | cmd //c "$SDK\\cmdline-tools\\latest\\bin\\sdkmanager.bat --licenses" 2>&1 | tail -2
cmd //c "$SDK\\cmdline-tools\\latest\\bin\\sdkmanager.bat platform-tools platforms android-34 build-tools 34.0.0" 2>&1 | tail -2
export ANDROID_HOME="C:\\Users\\Administrator\\android-sdk"

echo "== 4. Capacitor 工程 =="
node build_web.mjs
[ -d android ] || npx cap add android
npx cap sync android 2>&1 | tail -3

echo "== 5. Gradle/依赖国内镜像 =="
sed -i 's#distributionUrl=.*#distributionUrl=https\\://mirrors.cloud.tencent.com/gradle/gradle-8.2.1-bin.zip#' android/gradle/wrapper/gradle-wrapper.properties
mkdir -p /c/Users/Administrator/.gradle
cat > /c/Users/Administrator/.gradle/init.gradle <<'GRADLE'
def aliyun = ['https://maven.aliyun.com/repository/google', 'https://maven.aliyun.com/repository/public']
allprojects {
    buildscript {
        repositories {
            aliyun.each { u -> maven { url u } }
        }
    }
    repositories {
        aliyun.each { u -> maven { url u } }
    }
}
settingsEvaluated { s ->
    s.pluginManagement {
        repositories {
            aliyun.each { u -> maven { url u } }
        }
    }
    s.dependencyResolutionManagement {
        repositories {
            aliyun.each { u -> maven { url u } }
        }
    }
}
GRADLE

echo "== 6. Gradle assembleDebug =="
cd android || exit 1
cmd //c "gradlew.bat assembleDebug --no-daemon" 2>&1 | tail -8
ls -la app/build/outputs/apk/debug/
