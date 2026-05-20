# 综合 Hook：属性 / 签名 / Keystore / TLS / Native 边界

脚本：

```powershell
.\frida\hook_integrity_surfaces.js
```

这是只读观察脚本：打印调用、参数摘要、返回摘要和调用栈，不修改返回值，不伪造属性，不 dump 私钥。

## 已覆盖内容

- Build 指纹 / 系统属性
  - `android.os.SystemProperties.get/getInt/getLong/getBoolean`
  - native `__system_property_get`
  - 重点过滤：`ro.build.fingerprint`、`ro.product.*`、`ro.boot.*`、`ro.hardware`、`ro.build.tags`、`ro.vendor.build.fingerprint`

- 应用签名证书
  - `PackageManager.getPackageInfo`
  - `PackageManager.getPackageArchiveInfo`
  - `SigningInfo.getApkContentsSigners`
  - `SigningInfo.getSigningCertificateHistory`
  - `Signature.toByteArray`
  - `X509Certificate.getEncoded`

- Android Keystore / 硬件证明
  - `KeyStore.getInstance`
  - `KeyStore.getCertificate`
  - `KeyStore.getCertificateChain`
  - `KeyPairGenerator.getInstance`
  - `KeyPairGenerator.initialize`
  - `KeyGenParameterSpec.Builder.setAttestationChallenge`

- TLS / Conscrypt 证书
  - `X509TrustManager.checkServerTrusted`
  - `com.android.org.conscrypt.TrustManagerImpl.checkServerTrusted`
  - `CertificateFactory.generateCertificate`
  - `X509Certificate.getPublicKey`
  - `X509Certificate.getEncoded`

- Native/JNI 边界
  - `dlopen`
  - `android_dlopen_ext`
  - `RegisterNatives`
  - `open/openat/access/stat/lstat/fstatat`
  - `read`，默认只跟踪 fd，不打印 read 内容
  - `ioctl`，默认只打印 Keystore/KeyMint/Keymaster 相关可疑调用，避免 Binder/GPU 噪声刷屏
  - `__system_property_get`

## 先测普通 app

```powershell
adb shell am force-stop gr.nikolasspyr.integritycheck
frida -U -f gr.nikolasspyr.integritycheck -l .\frida\hook_integrity_surfaces.js -q -t 10
```

已在当前设备上测通，能看到 Java hook 安装列表和 `PackageManager.getPackageInfo` 调用。

## Hook GMS unstable

先启动或触发一次 Play Integrity API Checker，然后查 PID：

```powershell
adb shell pidof com.google.android.gms.unstable
```

再 attach：

```powershell
frida -U -p <PID> -l .\frida\hook_integrity_surfaces.js
```

然后在手机上点击 `CHECK`。如果没有输出，重新查 PID；`com.google.android.gms.unstable` 经常会在请求前后重启。

## 自动点击测试按钮

如果当前前台是 Play Integrity API Checker，Pixel 8 / 1080x2400 上可以用：

```powershell
adb shell input tap 540 1577
```

## 噪声开关

脚本顶部有配置：

```js
const config = {
  showJavaStack: true,
  showNativeCaller: true,
  showNativeBacktrace: false,
  logIoctl: true,
  logBinderIoctl: false,
  logNativeFileReads: false,
  logAllNativeFiles: false,
};
```

建议默认保持：

- `showNativeBacktrace: false`：当前 Android 16/arm64 上完整 native backtrace 容易让 Frida agent 不稳定
- `logBinderIoctl: false`：Binder ioctl 非常多，打开后日志会被淹没
- `logNativeFileReads: false`：只看打开了什么文件，不打印读取内容

## 当前实测状态

已确认：

- Java hook 可以稳定安装
- native hook 可以稳定安装
- `RegisterNatives` 已能从 `libart.so` 符号表定位
- `open64/stat64/lstat64` 和 `open/stat/lstat` 在本设备上共享地址，脚本会自动跳过重复 hook

