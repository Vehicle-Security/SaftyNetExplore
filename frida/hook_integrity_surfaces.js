/*
 * Read-only Frida probe for Play Integrity / DroidGuard observation.
 *
 * Hooks:
 *   - Build/system properties: SystemProperties and __system_property_get
 *   - App signing certificate APIs
 *   - Android Keystore / attestation APIs
 *   - TLS / Conscrypt certificate APIs
 *   - Native/JNI boundary APIs: dlopen, RegisterNatives, open/read/access/stat/ioctl
 *
 * This script logs calls and compact metadata only. It does not modify returns.
 */

'use strict';

const config = {
  showJavaStack: true,
  showNativeCaller: true,
  showNativeBacktrace: false,
  nativeBacktraceLimit: 12,
  logBinderTransact: true,
  logIoctl: true,
  logBinderIoctl: false,
  logNativeFileReads: false,
  logAllNativeFiles: false,
  maxStringLen: 240,
  maxBytePreview: 32,
};

const watchedPropertyExact = [
  'ro.build.fingerprint',
  'ro.hardware',
  'ro.build.tags',
  'ro.vendor.build.fingerprint',
];

const watchedPropertyPrefixes = [
  'ro.product.',
  'ro.boot.',
  'ro.build.',
  'ro.vendor.build.',
  'ro.system.build.',
  'ro.system_ext.build.',
  'ro.product.build.',
  'ro.odm.build.',
  'ro.vendor.',
  'persist.',
];

const nativeFileFragments = [
  '/proc/self/cmdline',
  '/proc/self/maps',
  '/proc/self/mounts',
  '/proc/self/status',
  '/proc/sys/kernel/random/boot_id',
  '/proc/mounts',
  '/sys/fs/selinux',
  '/sys/kernel/debug',
  '/system/build.prop',
  '/vendor/build.prop',
  '/odm/build.prop',
  '/product/build.prop',
  '/system_ext/build.prop',
  '/apex/',
  '/dev/binder',
  '/dev/hwbinder',
  '/dev/vndbinder',
  'build.prop',
  'keymaster',
  'keymint',
  'keystore',
  'attestation',
  'cert',
];

function limitString(value) {
  if (value === null || value === undefined) return String(value);
  const s = String(value);
  if (s.length <= config.maxStringLen) return s;
  return s.slice(0, config.maxStringLen) + '...<truncated>';
}

function banner(kind, message) {
  console.log('\n[' + kind + '] ' + limitString(message));
}

function safeToString(value) {
  try {
    if (value === null || value === undefined) return String(value);
    return limitString(value.toString());
  } catch (e) {
    return '<toString error: ' + e + '>';
  }
}

function safeReadCString(ptrValue) {
  try {
    if (!ptrValue || ptrValue.isNull()) return '<null>';
    return limitString(ptrValue.readCString());
  } catch (e) {
    return '<read error: ' + e + '>';
  }
}

function ptrKey(ptrValue) {
  try {
    return ptrValue.toString();
  } catch (e) {
    return '<ptr>';
  }
}

function byteArraySummary(byteArray) {
  try {
    if (byteArray === null || byteArray === undefined) return '<null>';
    const length = byteArray.length;
    const previewLen = Math.min(length, config.maxBytePreview);
    const parts = [];
    for (let i = 0; i < previewLen; i++) {
      let b = byteArray[i];
      if (b < 0) b += 256;
      parts.push(('0' + b.toString(16)).slice(-2));
    }
    return 'len=' + length + ' preview=' + parts.join('');
  } catch (e) {
    return '<byte summary error: ' + e + '>';
  }
}

function javaArrayLength(value) {
  try {
    return value ? value.length : 0;
  } catch (e) {
    return '<length error>';
  }
}

function shouldLogProperty(name) {
  if (!name) return false;
  const key = String(name).toLowerCase();
  if (watchedPropertyExact.indexOf(key) !== -1) return true;
  return watchedPropertyPrefixes.some((prefix) => key.startsWith(prefix));
}

function shouldLogNativeFile(path) {
  if (!path) return false;
  if (config.logAllNativeFiles) return true;
  const p = String(path).toLowerCase();
  return nativeFileFragments.some((fragment) => p.indexOf(fragment) !== -1);
}

function getExport(name) {
  try {
    if (typeof Module.findExportByName === 'function') return Module.findExportByName(null, name);
    if (typeof Module.getGlobalExportByName === 'function') return Module.getGlobalExportByName(name);
  } catch (e) {
    if (name !== 'RegisterNatives') return null;
  }

  if (name === 'RegisterNatives') return findRegisterNatives();
  return null;
}

function findRegisterNatives() {
  try {
    const art = Process.getModuleByName('libart.so');
    const symbols = art.enumerateSymbols();
    for (let i = 0; i < symbols.length; i++) {
      const s = symbols[i];
      const n = s.name || '';
      if (n.indexOf('RegisterNatives') !== -1 &&
          n.indexOf('CheckJNI') === -1 &&
          n.indexOf('JNI') !== -1) {
        return s.address;
      }
    }
  } catch (e) {
    return null;
  }

  return null;
}

function nativeCaller(ctx) {
  if (!config.showNativeCaller) return '';
  try {
    return DebugSymbol.fromAddress(ctx.returnAddress).toString();
  } catch (e) {
    return '<native caller error: ' + e + '>';
  }
}

function nativeBacktrace(ctx) {
  if (!config.showNativeBacktrace) return '';
  try {
    return Thread.backtrace(ctx.context, Backtracer.FUZZY)
      .slice(0, config.nativeBacktraceLimit)
      .map(DebugSymbol.fromAddress)
      .join('\n');
  } catch (e) {
    return '<native backtrace error: ' + e + '>';
  }
}

const attachedNativeAddresses = {};

function attachExport(name, callbacks) {
  const address = getExport(name);
  if (!address) {
    console.log('[native] ' + name + ' export not found');
    return false;
  }

  const addressKey = address.toString();
  if (attachedNativeAddresses[addressKey]) {
    console.log('[native] ' + name + ' shares address with ' + attachedNativeAddresses[addressKey] + ', skipping duplicate hook');
    return true;
  }

  attachedNativeAddresses[addressKey] = name;
  Interceptor.attach(address, callbacks);
  console.log('[native] ' + name + ' hook installed at ' + address);
  return true;
}

const fdPaths = {};
const binderDescriptors = {};
let nativeHooksInstalled = false;

function installNativeHooksOnce() {
  if (nativeHooksInstalled) return;
  nativeHooksInstalled = true;
  installNativeHooks();
}

function shouldLogIoctl(path, caller) {
  if (!config.logIoctl) return false;

  const p = String(path || '').toLowerCase();
  const c = String(caller || '').toLowerCase();

  if (config.logBinderIoctl &&
      (p.indexOf('/dev/binder') !== -1 || p.indexOf('/dev/hwbinder') !== -1 || p.indexOf('/dev/vndbinder') !== -1)) {
    return true;
  }

  return p.indexOf('keystore') !== -1 ||
    p.indexOf('keymint') !== -1 ||
    p.indexOf('keymaster') !== -1 ||
    c.indexOf('keystore') !== -1 ||
    c.indexOf('keymint') !== -1 ||
    c.indexOf('keymaster') !== -1 ||
    c.indexOf('trusty') !== -1 ||
    c.indexOf('citadel') !== -1;
}

function shouldLogBinderDescriptor(descriptor) {
  if (!config.logBinderTransact || !descriptor) return false;

  const d = String(descriptor).toLowerCase();
  return d.indexOf('keystore') !== -1 ||
    d.indexOf('keymint') !== -1 ||
    d.indexOf('keymaster') !== -1 ||
    d.indexOf('droidguard') !== -1 ||
    d.indexOf('google.android.gms') !== -1 ||
    d.indexOf('playintegrity') !== -1 ||
    d.indexOf('integrity') !== -1;
}

function installNativeHooks() {
  attachExport('__system_property_get', {
    onEnter(args) {
      this.name = safeReadCString(args[0]);
      this.valuePtr = args[1];
      this.shouldLog = shouldLogProperty(this.name);
      this.caller = this.shouldLog ? nativeCaller(this) : '';
      this.backtrace = this.shouldLog ? nativeBacktrace(this) : '';
    },
    onLeave(retval) {
      if (!this.shouldLog) return;
      const value = this.valuePtr ? safeReadCString(this.valuePtr) : '<no value ptr>';
      banner('native:__system_property_get', this.name + ' => ' + value + ' (len=' + retval.toInt32() + ')');
      if (this.caller) console.log('caller: ' + this.caller);
      if (this.backtrace) console.log(this.backtrace);
    },
  });

  ['dlopen', 'android_dlopen_ext'].forEach((name) => {
    attachExport(name, {
      onEnter(args) {
        this.path = safeReadCString(args[0]);
        this.caller = nativeCaller(this);
      },
      onLeave(retval) {
        banner('native:' + name, this.path + ' => ' + retval);
        if (this.caller) console.log('caller: ' + this.caller);
      },
    });
  });

  ['open', 'open64', 'openat', 'access', 'faccessat', 'stat', 'stat64', 'lstat', 'lstat64', 'fstatat'].forEach((name) => {
    attachExport(name, {
      onEnter(args) {
        if (name === 'openat' || name === 'faccessat' || name === 'fstatat') {
          this.path = safeReadCString(args[1]);
        } else {
          this.path = safeReadCString(args[0]);
        }
        this.shouldLog = shouldLogNativeFile(this.path);
        this.caller = this.shouldLog ? nativeCaller(this) : '';
      },
      onLeave(retval) {
        if ((name === 'open' || name === 'open64' || name === 'openat') && retval.toInt32() >= 0) {
          fdPaths[String(retval.toInt32())] = this.path;
        }
        if (!this.shouldLog) return;
        banner('native:' + name, this.path + ' => ' + retval);
        if (this.caller) console.log('caller: ' + this.caller);
      },
    });
  });

  attachExport('read', {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.path = fdPaths[String(this.fd)];
      this.count = args[2].toInt32();
      this.shouldLog = config.logNativeFileReads && !!this.path;
      this.caller = this.shouldLog ? nativeCaller(this) : '';
    },
    onLeave(retval) {
      if (!this.shouldLog) return;
      banner('native:read', 'fd=' + this.fd + ' path=' + this.path + ' requested=' + this.count + ' read=' + retval.toInt32());
      if (this.caller) console.log('caller: ' + this.caller);
    },
  });

  attachExport('close', {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.path = fdPaths[String(this.fd)];
    },
    onLeave() {
      if (this.path) delete fdPaths[String(this.fd)];
    },
  });

  attachExport('ioctl', {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.request = args[1];
      this.path = fdPaths[String(this.fd)] || '<unknown>';
      this.caller = nativeCaller(this);
      this.shouldLog = shouldLogIoctl(this.path, this.caller);
    },
    onLeave(retval) {
      if (!this.shouldLog) return;
      banner('native:ioctl', 'fd=' + this.fd + ' path=' + this.path + ' request=' + this.request + ' => ' + retval);
      if (this.caller) console.log('caller: ' + this.caller);
    },
  });

  attachExport('RegisterNatives', {
    onEnter(args) {
      this.env = args[0];
      this.clazz = args[1];
      this.methods = args[2];
      this.count = args[3].toInt32();
      this.caller = nativeCaller(this);
      this.methodSummary = [];

      try {
        const entrySize = Process.pointerSize * 3;
        const max = Math.min(this.count, 32);
        for (let i = 0; i < max; i++) {
          const entry = this.methods.add(i * entrySize);
          const namePtr = entry.readPointer();
          const sigPtr = entry.add(Process.pointerSize).readPointer();
          const fnPtr = entry.add(Process.pointerSize * 2).readPointer();
          const methodName = safeReadCString(namePtr);
          const sig = safeReadCString(sigPtr);
          const fn = DebugSymbol.fromAddress(fnPtr).toString();
          this.methodSummary.push(methodName + sig + ' -> ' + fn);
        }
        if (this.count > max) this.methodSummary.push('... ' + (this.count - max) + ' more');
      } catch (e) {
        this.methodSummary.push('<method parse error: ' + e + '>');
      }
    },
    onLeave(retval) {
      banner('native:RegisterNatives', 'count=' + this.count + ' => ' + retval);
      if (this.caller) console.log('caller: ' + this.caller);
      if (this.methodSummary && this.methodSummary.length) console.log(this.methodSummary.join('\n'));
    },
  });
}

function installJavaHooks(attempt) {
  attempt = attempt || 1;

  if (!Java.available) {
    console.log('[java] Java runtime is not available in this process');
    installNativeHooksOnce();
    return;
  }

  try {
  Java.perform(function () {
    try {
    const Log = Java.use('android.util.Log');
    const Exception = Java.use('java.lang.Exception');

    function javaStack() {
      if (!config.showJavaStack) return '';
      try {
        return Log.getStackTraceString(Exception.$new());
      } catch (e) {
        return '<stack error: ' + e + '>';
      }
    }

    function logJava(kind, message, includeStack) {
      banner(kind, message);
      if (includeStack) {
        const stack = javaStack();
        if (stack) console.log(stack);
      }
    }

    function useClass(name) {
      try {
        return Java.use(name);
      } catch (e) {
        console.log('[java] class not available: ' + name + ' (' + e + ')');
        return null;
      }
    }

    function hookOverloads(className, methodName, kind, summarizer, includeStack) {
      const clazz = useClass(className);
      if (!clazz || !clazz[methodName] || !clazz[methodName].overloads) return;

      clazz[methodName].overloads.forEach(function (overload) {
        const signature = overload.argumentTypes.map((t) => t.className).join(', ');
        overload.implementation = function () {
          const args = Array.prototype.slice.call(arguments);
          let ret;
          let threw = false;
          let err;

          try {
            ret = overload.apply(this, args);
          } catch (e) {
            threw = true;
            err = e;
          }

          try {
            const summary = summarizer ? summarizer(args, ret, threw, err, signature, this) : '';
            logJava(kind + '.' + methodName, '(' + signature + ') ' + summary, includeStack);
          } catch (logError) {
            console.log('[java] logging error in ' + className + '.' + methodName + ': ' + logError);
          }

          if (threw) throw err;
          return ret;
        };
      });

      console.log('[java] ' + className + '.' + methodName + ' hooks installed (' + clazz[methodName].overloads.length + ' overloads)');
    }

    function arg(args, index) {
      return index < args.length ? safeToString(args[index]) : '<missing>';
    }

    function resultSummary(ret, threw, err) {
      if (threw) return 'threw=' + err;
      return 'ret=' + safeToString(ret);
    }

    function packageInfoSummary(packageInfo) {
      try {
        if (!packageInfo) return '<null packageInfo>';
        const parts = [
          'package=' + safeToString(packageInfo.packageName.value),
          'versionName=' + safeToString(packageInfo.versionName.value),
        ];

        try {
          parts.push('longVersionCode=' + packageInfo.getLongVersionCode());
        } catch (e) {
          parts.push('versionCode=' + packageInfo.versionCode.value);
        }

        if (packageInfo.signatures.value) {
          parts.push('signatures=' + javaArrayLength(packageInfo.signatures.value));
        }

        if (packageInfo.signingInfo.value) {
          parts.push('signingInfo=true');
        }

        return parts.join(' ');
      } catch (e) {
        return safeToString(packageInfo);
      }
    }

    function certSummary(cert) {
      try {
        if (!cert) return '<null cert>';
        const X509 = Java.use('java.security.cert.X509Certificate');
        const x509 = Java.cast(cert, X509);
        const subject = x509.getSubjectDN();
        const issuer = x509.getIssuerDN();
        return 'subject=' + safeToString(subject) + ' issuer=' + safeToString(issuer);
      } catch (e) {
        return safeToString(cert);
      }
    }

    const SystemProperties = useClass('android.os.SystemProperties');
    if (SystemProperties) {
      function logProperty(method, key, value) {
        if (!shouldLogProperty(key)) return;
        logJava('java:SystemProperties.' + method, key + ' => ' + value, true);
      }

      SystemProperties.get.overload('java.lang.String').implementation = function (key) {
        const ret = this.get(key);
        logProperty('get(String)', key, ret);
        return ret;
      };

      SystemProperties.get.overload('java.lang.String', 'java.lang.String').implementation = function (key, def) {
        const ret = this.get(key, def);
        logProperty('get(String,String)', key, ret);
        return ret;
      };

      SystemProperties.getInt.overload('java.lang.String', 'int').implementation = function (key, def) {
        const ret = this.getInt(key, def);
        logProperty('getInt(String,int)', key, ret);
        return ret;
      };

      SystemProperties.getLong.overload('java.lang.String', 'long').implementation = function (key, def) {
        const ret = this.getLong(key, def);
        logProperty('getLong(String,long)', key, ret);
        return ret;
      };

      SystemProperties.getBoolean.overload('java.lang.String', 'boolean').implementation = function (key, def) {
        const ret = this.getBoolean(key, def);
        logProperty('getBoolean(String,boolean)', key, ret);
        return ret;
      };

      console.log('[java] android.os.SystemProperties hooks installed');
    }

    ['android.app.ApplicationPackageManager', 'android.content.pm.PackageManager'].forEach(function (className) {
      hookOverloads(className, 'getPackageInfo', 'java:PackageManager', function (args, ret, threw, err, sig) {
        return 'pkg=' + arg(args, 0) + ' flags=' + arg(args, 1) + ' ' + (threw ? 'threw=' + err : packageInfoSummary(ret));
      }, true);

      hookOverloads(className, 'getPackageArchiveInfo', 'java:PackageManager', function (args, ret, threw, err) {
        return 'archive=' + arg(args, 0) + ' flags=' + arg(args, 1) + ' ' + (threw ? 'threw=' + err : packageInfoSummary(ret));
      }, true);
    });

    hookOverloads('android.content.pm.SigningInfo', 'getApkContentsSigners', 'java:SigningInfo', function (args, ret, threw, err) {
      const count = !threw && ret ? ret.length : '<none>';
      return 'count=' + count + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('android.content.pm.SigningInfo', 'getSigningCertificateHistory', 'java:SigningInfo', function (args, ret, threw, err) {
      const count = !threw && ret ? ret.length : '<none>';
      return 'count=' + count + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('android.content.pm.Signature', 'toByteArray', 'java:Signature', function (args, ret, threw, err) {
      return threw ? 'threw=' + err : byteArraySummary(ret);
    }, true);

    hookOverloads('java.security.KeyStore', 'getInstance', 'java:KeyStore', function (args, ret, threw, err) {
      return 'type=' + arg(args, 0) + ' provider=' + arg(args, 1) + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('java.security.KeyStore', 'getCertificate', 'java:KeyStore', function (args, ret, threw, err) {
      return 'alias=' + arg(args, 0) + ' ' + (threw ? 'threw=' + err : certSummary(ret));
    }, true);

    hookOverloads('java.security.KeyStore', 'getCertificateChain', 'java:KeyStore', function (args, ret, threw, err) {
      const count = !threw && ret ? ret.length : '<none>';
      return 'alias=' + arg(args, 0) + ' count=' + count + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('java.security.KeyPairGenerator', 'getInstance', 'java:KeyPairGenerator', function (args, ret, threw, err) {
      return 'algorithm=' + arg(args, 0) + ' provider=' + arg(args, 1) + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('java.security.KeyPairGenerator', 'initialize', 'java:KeyPairGenerator', function (args, ret, threw, err) {
      return 'params=' + arg(args, 0) + ' extra=' + arg(args, 1) + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('java.security.KeyPairGenerator', 'generateKeyPair', 'java:KeyPairGenerator', function (args, ret, threw, err) {
      return threw ? 'threw=' + err : 'keyPair=' + safeToString(ret);
    }, true);

    hookOverloads('android.security.keystore.KeyGenParameterSpec$Builder', '$init', 'java:KeyGenParameterSpec.Builder', function (args, ret, threw, err) {
      return 'alias=' + arg(args, 0) + ' purposes=' + arg(args, 1) + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('android.security.keystore.KeyGenParameterSpec$Builder', 'setAttestationChallenge', 'java:KeyGenParameterSpec.Builder', function (args, ret, threw, err) {
      return 'challenge=' + byteArraySummary(args[0]) + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('android.security.keystore.KeyGenParameterSpec$Builder', 'setDigests', 'java:KeyGenParameterSpec.Builder', function (args, ret, threw, err) {
      return 'digests=' + safeToString(args[0]) + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('android.security.keystore.KeyGenParameterSpec$Builder', 'setAlgorithmParameterSpec', 'java:KeyGenParameterSpec.Builder', function (args, ret, threw, err) {
      return 'params=' + arg(args, 0) + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('android.security.keystore.KeyGenParameterSpec$Builder', 'setIsStrongBoxBacked', 'java:KeyGenParameterSpec.Builder', function (args, ret, threw, err) {
      return 'enabled=' + arg(args, 0) + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('android.security.keystore2.AndroidKeyStoreKeyPairGeneratorSpi', 'generateKeyPair', 'java:AndroidKeyStoreKeyPairGeneratorSpi', function (args, ret, threw, err) {
      return threw ? 'threw=' + err : 'keyPair=' + safeToString(ret);
    }, true);

    hookOverloads('android.security.keystore2.AndroidKeyStoreSpi', 'engineGetCertificateChain', 'java:AndroidKeyStoreSpi', function (args, ret, threw, err) {
      const count = !threw && ret ? ret.length : '<none>';
      return 'alias=' + arg(args, 0) + ' count=' + count + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('java.security.cert.CertificateFactory', 'generateCertificate', 'java:CertificateFactory', function (args, ret, threw, err) {
      return 'input=' + arg(args, 0) + ' ' + (threw ? 'threw=' + err : certSummary(ret));
    }, true);

    hookOverloads('java.security.cert.X509Certificate', 'getEncoded', 'java:X509Certificate', function (args, ret, threw, err) {
      return threw ? 'threw=' + err : byteArraySummary(ret);
    }, true);

    hookOverloads('java.security.cert.X509Certificate', 'getPublicKey', 'java:X509Certificate', function (args, ret, threw, err) {
      return threw ? 'threw=' + err : 'publicKey=' + safeToString(ret);
    }, true);

    ['com.android.org.conscrypt.OpenSSLX509Certificate', 'sun.security.x509.X509CertImpl'].forEach(function (className) {
      hookOverloads(className, 'getEncoded', 'java:ConcreteX509Certificate', function (args, ret, threw, err) {
        return threw ? 'threw=' + err : byteArraySummary(ret);
      }, true);

      hookOverloads(className, 'getPublicKey', 'java:ConcreteX509Certificate', function (args, ret, threw, err) {
        return threw ? 'threw=' + err : 'publicKey=' + safeToString(ret);
      }, true);
    });

    hookOverloads('javax.net.ssl.X509TrustManager', 'checkServerTrusted', 'java:X509TrustManager', function (args, ret, threw, err) {
      const chainCount = args[0] ? args[0].length : '<none>';
      return 'chain=' + chainCount + ' authType=' + arg(args, 1) + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('com.android.org.conscrypt.TrustManagerImpl', 'checkServerTrusted', 'java:TrustManagerImpl', function (args, ret, threw, err) {
      const chainCount = args[0] ? args[0].length : '<none>';
      return 'chain=' + chainCount + ' authType=' + arg(args, 1) + ' host=' + arg(args, 2) + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('java.lang.System', 'load', 'java:System', function (args, ret, threw, err) {
      return 'path=' + arg(args, 0) + ' ' + resultSummary(ret, threw, err);
    }, true);

    hookOverloads('java.lang.System', 'loadLibrary', 'java:System', function (args, ret, threw, err) {
      return 'library=' + arg(args, 0) + ' ' + resultSummary(ret, threw, err);
    }, true);

    const BinderProxy = useClass('android.os.BinderProxy');
    if (BinderProxy && BinderProxy.getInterfaceDescriptor) {
      BinderProxy.getInterfaceDescriptor.overloads.forEach(function (overload) {
        overload.implementation = function () {
          const ret = overload.apply(this, arguments);
          try {
            binderDescriptors[safeToString(this)] = safeToString(ret);
          } catch (e) {
            // Keep descriptor caching best-effort; the transact hook must stay quiet.
          }
          return ret;
        };
      });
      console.log('[java] android.os.BinderProxy.getInterfaceDescriptor hooks installed (' + BinderProxy.getInterfaceDescriptor.overloads.length + ' overloads)');
    }

    if (BinderProxy && BinderProxy.transact) {
      BinderProxy.transact.overloads.forEach(function (overload) {
        const signature = overload.argumentTypes.map((t) => t.className).join(', ');
        overload.implementation = function () {
          const args = Array.prototype.slice.call(arguments);
          const descriptor = binderDescriptors[safeToString(this)] || '<unknown>';

          let ret;
          let threw = false;
          let err;
          try {
            ret = overload.apply(this, args);
          } catch (e) {
            threw = true;
            err = e;
          }

          if (shouldLogBinderDescriptor(descriptor)) {
            logJava('java:BinderProxy.transact', '(' + signature + ') descriptor=' + descriptor + ' code=' + arg(args, 0) + ' flags=' + arg(args, 3) + ' ' + resultSummary(ret, threw, err), true);
          }

          if (threw) throw err;
          return ret;
        };
      });
      console.log('[java] android.os.BinderProxy.transact hooks installed (' + BinderProxy.transact.overloads.length + ' overloads)');
    }

    console.log('[java] comprehensive Java hooks installed');
    installNativeHooksOnce();
    } catch (e) {
      console.log('[java] comprehensive Java hook install failed: ' + (e.stack || e));
      if (attempt >= 5) installNativeHooksOnce();
    }
  });
  } catch (e) {
    console.log('[java] Java.perform failed on attempt ' + attempt + ': ' + (e.stack || e));
    if (attempt < 5) {
      setTimeout(function () {
        installJavaHooks(attempt + 1);
      }, 1500);
    } else {
      installNativeHooksOnce();
    }
  }
}

setImmediate(function () {
  console.log('[*] Loading read-only integrity surface probe in ' + Process.name + ' pid=' + Process.id);
  setTimeout(installJavaHooks, 800);
});
