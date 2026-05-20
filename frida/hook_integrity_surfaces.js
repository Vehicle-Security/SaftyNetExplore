/*
 * Read-only Frida probe for Play Integrity / DroidGuard observation.
 *
 * Hooks:
 *   - Build/system properties: SystemProperties, Build/Build.VERSION reflection
 *     writes, __system_property_get, __system_property_read_callback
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
  logDlsym: true,
  logSuspiciousModules: true,
  logBuildReflection: true,
  logJniBuildFields: true,
  dumpSuspiciousModules: false,
  dumpDirectory: '/data/data/com.google.android.gms/cache/frida-dumps',
  dumpMaxModuleBytes: 128 * 1024 * 1024,
  dumpChunkSize: 64 * 1024,
  logDroidGuardOffsetHooks: false,
  logBinderTransact: true,
  logIoctl: true,
  logBinderIoctl: false,
  logNativeFileReads: false,
  logAllNativeFiles: false,
  maxStringLen: 240,
  maxBytePreview: 32,
};

const suspiciousModuleFragments = [
  'droidguard',
  'dguard',
  'libdg',
  'libd',
  'google',
  'gms',
  'play',
  'integrity',
  'snet',
  'safety',
];

const droidGuardOffsetHooks = [
  {
    name: 'property_read_callback_trampoline_call',
    offset: 0x6d10,
    type: 'trampoline-call',
  },
  {
    name: 'property_read_callback_trampoline_return',
    offset: 0x6d14,
    type: 'trampoline-return',
  },
  {
    name: 'dlsym_property_find_callsite',
    offset: 0x56cac,
    type: 'dlsym-callsite',
  },
  {
    name: 'dlsym_property_find_after',
    offset: 0x56cb0,
    type: 'dlsym-after',
  },
];

const dlsymInterestingSymbols = [
  'jni_onload',
  'registernatives',
  '__system_property_get',
  '__system_property_find',
  '__system_property_read_callback',
  'android_dlopen_ext',
  'dlopen',
  'open',
  'access',
  'stat',
  'ioctl',
  'key',
  'cert',
];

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

function basename(path) {
  try {
    const s = String(path || '');
    const parts = s.split('/');
    return parts[parts.length - 1] || s;
  } catch (e) {
    return String(path);
  }
}

function sanitizeFilename(value) {
  try {
    const s = String(value || 'unnamed');
    const cleaned = s.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '');
    return (cleaned || 'unnamed').slice(0, 140);
  } catch (e) {
    return 'unnamed';
  }
}

function moduleInfoByAddress(address) {
  try {
    const module = Process.getModuleByAddress(address);
    const offset = ptr(address).sub(module.base);
    const symbol = DebugSymbol.fromAddress(address).toString();
    return module.name + '!' + offset + ' addr=' + address + ' base=' + module.base + ' path=' + module.path + ' symbol=' + symbol;
  } catch (e) {
    try {
      return DebugSymbol.fromAddress(address).toString();
    } catch (inner) {
      return String(address);
    }
  }
}

function moduleInfoByName(name) {
  try {
    const module = Process.getModuleByName(name);
    return module.name + ' base=' + module.base + ' size=' + module.size + ' path=' + module.path;
  } catch (e) {
    return '<module not found: ' + name + '>';
  }
}

function isSuspiciousModuleName(nameOrPath) {
  const s = String(nameOrPath || '').toLowerCase();
  if (!s) return false;

  if (/libd[0-9a-f]{8,}\.so/i.test(s)) return true;
  return suspiciousModuleFragments.some((fragment) => s.indexOf(fragment) !== -1);
}

function shouldLogDlsym(symbolName) {
  if (!config.logDlsym || !symbolName) return false;
  const s = String(symbolName).toLowerCase();
  return dlsymInterestingSymbols.some((fragment) => s.indexOf(fragment) !== -1);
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
    if (name !== 'RegisterNatives' && name !== 'JNI_OnLoad') return null;
  }

  if (name === 'RegisterNatives') return findRegisterNatives();
  if (name === 'JNI_OnLoad') return findJniOnLoad();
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

function findJniOnLoad() {
  try {
    const modules = Process.enumerateModules();
    for (let i = 0; i < modules.length; i++) {
      const module = modules[i];
      if (!isSuspiciousModuleName(module.name) && !isSuspiciousModuleName(module.path)) continue;

      const exports = module.enumerateExports();
      for (let j = 0; j < exports.length; j++) {
        if (exports[j].name === 'JNI_OnLoad') return exports[j].address;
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
    return moduleInfoByAddress(ctx.returnAddress);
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
const propInfoNames = {};
const propertyReadCallbacks = [];
const dumpedModules = {};
const attachedDroidGuardOffsetHooks = {};
const jniStaticFieldNames = {};
const attachedJniFunctionAddresses = {};
let nativeHooksInstalled = false;

function installNativeHooksOnce() {
  if (nativeHooksInstalled) return;
  nativeHooksInstalled = true;
  installNativeHooks();
}

function mkdirs(path) {
  try {
    const mkdirPtr = getExport('mkdir');
    if (!mkdirPtr) return false;
    const mkdirFn = new NativeFunction(mkdirPtr, 'int', ['pointer', 'int']);
    const parts = String(path || '').split('/').filter((part) => part.length > 0);
    let current = '';

    for (let i = 0; i < parts.length; i++) {
      current += '/' + parts[i];
      mkdirFn(Memory.allocUtf8String(current), 0x1c0); // 0700
    }

    return true;
  } catch (e) {
    console.log('[dump] mkdirs failed: ' + e);
    return false;
  }
}

function writeTextFile(path, content) {
  let file = null;
  try {
    file = new File(path, 'w');
    file.write(content);
    file.flush();
    return true;
  } catch (e) {
    console.log('[dump] write text failed: ' + path + ' error=' + e);
    return false;
  } finally {
    try {
      if (file) file.close();
    } catch (ignored) {}
  }
}

function writeMemoryRange(path, base, size) {
  let file = null;
  let written = 0;

  try {
    file = new File(path, 'wb');
    while (written < size) {
      const chunkSize = Math.min(config.dumpChunkSize, size - written);
      const bytes = Memory.readByteArray(base.add(written), chunkSize);
      file.write(bytes);
      written += chunkSize;
    }
    file.flush();
    return written;
  } catch (e) {
    console.log('[dump] write range failed: ' + path + ' base=' + base + ' written=' + written + '/' + size + ' error=' + e);
    return written;
  } finally {
    try {
      if (file) file.close();
    } catch (ignored) {}
  }
}

function ptrMax(a, b) {
  return a.compare(b) >= 0 ? a : b;
}

function ptrMin(a, b) {
  return a.compare(b) <= 0 ? a : b;
}

function enumerateReadableRangesForModule(module) {
  const readableProtections = ['r--', 'r-x', 'rw-', 'rwx'];
  const moduleStart = module.base;
  const moduleEnd = module.base.add(module.size);
  const ranges = [];

  readableProtections.forEach((protection) => {
    try {
      const processRanges = Process.enumerateRanges({ protection: protection, coalesce: false });
      processRanges.forEach((range) => {
        const rangeStart = range.base;
        const rangeEnd = range.base.add(range.size);
        if (rangeEnd.compare(moduleStart) <= 0 || rangeStart.compare(moduleEnd) >= 0) return;

        const start = ptrMax(rangeStart, moduleStart);
        const end = ptrMin(rangeEnd, moduleEnd);
        const size = end.sub(start).toInt32();
        if (size <= 0) return;

        ranges.push({
          base: start,
          size: size,
          protection: range.protection || protection,
        });
      });
    } catch (e) {
      console.log('[dump] enumerate ranges failed for ' + protection + ': ' + e);
    }
  });

  ranges.sort((a, b) => a.base.compare(b.base));
  return ranges;
}

function maybeDumpModule(module, reason) {
  if (!config.dumpSuspiciousModules) return;
  if (!module) return;
  if (!isSuspiciousModuleName(module.name) && !isSuspiciousModuleName(module.path)) return;

  const key = module.name + '@' + module.base;
  if (dumpedModules[key]) return;
  dumpedModules[key] = true;

  if (!mkdirs(config.dumpDirectory)) {
    console.log('[dump] cannot create dump directory: ' + config.dumpDirectory);
    return;
  }

  const safeName = sanitizeFilename(module.name + '_' + module.base);
  const manifestPath = config.dumpDirectory + '/' + safeName + '.manifest.json';
  const ranges = enumerateReadableRangesForModule(module);
  const manifest = {
    reason: reason || '',
    name: module.name,
    path: module.path,
    base: module.base.toString(),
    size: module.size,
    maxBytes: config.dumpMaxModuleBytes,
    ranges: [],
  };

  let total = 0;
  for (let i = 0; i < ranges.length; i++) {
    if (total >= config.dumpMaxModuleBytes) break;

    const range = ranges[i];
    const size = Math.min(range.size, config.dumpMaxModuleBytes - total);
    const rangeName = safeName + '_range' + i + '_' +
      range.base.toString().replace('0x', '') + '_' +
      range.protection.replace(/[^A-Za-z0-9]+/g, '') + '.bin';
    const rangePath = config.dumpDirectory + '/' + rangeName;
    const written = writeMemoryRange(rangePath, range.base, size);
    total += written;

    manifest.ranges.push({
      file: rangeName,
      base: range.base.toString(),
      size: size,
      written: written,
      protection: range.protection,
      moduleOffset: range.base.sub(module.base).toString(),
    });
  }

  manifest.totalWritten = total;
  writeTextFile(manifestPath, JSON.stringify(manifest, null, 2));
  banner('dump:module', module.name + ' ranges=' + manifest.ranges.length + ' bytes=' + total + ' dir=' + config.dumpDirectory);
  console.log('manifest: ' + manifestPath);
}

function findLoadedModulesForPath(path) {
  const result = [];
  const loadedBaseName = basename(path);

  try {
    const modules = Process.enumerateModules();
    modules.forEach((module) => {
      if (module.name === loadedBaseName ||
          String(module.path || '').indexOf(path) !== -1 ||
          String(module.path || '').indexOf(loadedBaseName) !== -1) {
        result.push(module);
      }
    });
  } catch (e) {
    console.log('[dump] enumerate modules failed: ' + e);
  }

  return result;
}

function dumpAlreadyLoadedSuspiciousModules() {
  if (!config.dumpSuspiciousModules) return;

  try {
    Process.enumerateModules().forEach((module) => {
      if (isSuspiciousModuleName(module.name) || isSuspiciousModuleName(module.path)) {
        maybeDumpModule(module, 'already-loaded');
      }
    });
  } catch (e) {
    console.log('[dump] already-loaded scan failed: ' + e);
  }
}

function safeContextPtr(ctx, registerName) {
  try {
    return ctx.context[registerName];
  } catch (e) {
    return ptr(0);
  }
}

function pointerPreview(value) {
  try {
    if (!value || value.isNull()) return String(value);
    const cstr = safeReadCString(value);
    if (cstr.indexOf('<read error:') !== 0 && cstr !== '<null>') {
      return value + ' "' + cstr + '"';
    }
    return value + ' ' + moduleInfoByAddress(value);
  } catch (e) {
    return String(value);
  }
}

function attachDroidGuardOffsetHooks(module, reason) {
  if (!config.logDroidGuardOffsetHooks) return;
  if (!module) return;
  if (!isSuspiciousModuleName(module.name) && !isSuspiciousModuleName(module.path)) return;

  droidGuardOffsetHooks.forEach((hook) => {
    const address = module.base.add(hook.offset);
    const key = module.name + '@' + module.base + '+' + hook.offset.toString(16);
    if (attachedDroidGuardOffsetHooks[key]) return;
    attachedDroidGuardOffsetHooks[key] = true;

    try {
      Interceptor.attach(address, {
        onEnter() {
          if (hook.type === 'trampoline-call') {
            const target = safeContextPtr(this, 'x10');
            banner('offset:' + hook.name, module.name + '+0x' + hook.offset.toString(16) + ' target=' + moduleInfoByAddress(target));
            for (let i = 0; i < 8; i++) {
              const reg = 'x' + i;
              console.log(reg + '=' + pointerPreview(safeContextPtr(this, reg)));
            }
          } else if (hook.type === 'trampoline-return') {
            banner('offset:' + hook.name, module.name + '+0x' + hook.offset.toString(16) + ' x0=' + pointerPreview(safeContextPtr(this, 'x0')));
          } else if (hook.type === 'dlsym-callsite') {
            banner('offset:' + hook.name, module.name + '+0x' + hook.offset.toString(16) +
              ' handle=' + safeContextPtr(this, 'x0') +
              ' symbol=' + pointerPreview(safeContextPtr(this, 'x1')));
          } else if (hook.type === 'dlsym-after') {
            banner('offset:' + hook.name, module.name + '+0x' + hook.offset.toString(16) +
              ' result=' + pointerPreview(safeContextPtr(this, 'x0')));
          }
        },
      });

      console.log('[offset] hook installed ' + hook.name + ' at ' + address + ' module=' + module.name + ' reason=' + reason);
    } catch (e) {
      console.log('[offset] hook failed ' + hook.name + ' at ' + address + ': ' + e);
    }
  });
}

function attachAlreadyLoadedDroidGuardOffsetHooks() {
  if (!config.logDroidGuardOffsetHooks) return;

  try {
    Process.enumerateModules().forEach((module) => {
      if (isSuspiciousModuleName(module.name) || isSuspiciousModuleName(module.path)) {
        attachDroidGuardOffsetHooks(module, 'already-loaded');
      }
    });
  } catch (e) {
    console.log('[offset] already-loaded scan failed: ' + e);
  }
}

function isBuildJniClassName(className) {
  return className === 'android.os.Build' ||
    className === 'android.os.Build$VERSION' ||
    String(className || '').indexOf('android.os.Build$VERSION_') === 0;
}

function jniClassName(env, clazz) {
  try {
    return env.getClassName(clazz);
  } catch (e) {
    return '<class error: ' + e + '>';
  }
}

function jniObjectSummary(value) {
  try {
    if (!value || value.isNull()) return '<null>';

    const env = Java.vm.getEnv();
    const className = env.getObjectClassName(value);
    if (className === 'java.lang.String') {
      return '"' + env.getStringUtfChars(value, null).readCString() + '"';
    }

    return value + ' class=' + className;
  } catch (e) {
    return String(value) + ' <object summary error: ' + e + '>';
  }
}

function jniTableFunction(index) {
  try {
    const env = Java.vm.getEnv();
    const table = env.handle.readPointer();
    return table.add(index * Process.pointerSize).readPointer();
  } catch (e) {
    console.log('[jni] cannot resolve function table index ' + index + ': ' + e);
    return null;
  }
}

function attachJniFunction(index, name, callbacks) {
  const address = jniTableFunction(index);
  if (!address || address.isNull()) return false;

  const key = address.toString();
  if (attachedJniFunctionAddresses[key]) {
    console.log('[jni] ' + name + ' shares address with ' + attachedJniFunctionAddresses[key] + ', skipping duplicate hook');
    return true;
  }

  attachedJniFunctionAddresses[key] = name;
  try {
    Interceptor.attach(address, callbacks);
    console.log('[jni] ' + name + ' hook installed at ' + address + ' index=' + index);
    return true;
  } catch (e) {
    console.log('[jni] ' + name + ' hook failed at ' + address + ': ' + e);
    return false;
  }
}

function installJniBuildFieldHooks() {
  if (!config.logJniBuildFields) return;
  if (!Java.available) return;

  Java.perform(function () {
    const staticFieldGetters = [
      { index: 145, name: 'GetStaticObjectField', kind: 'object' },
      { index: 146, name: 'GetStaticBooleanField', kind: 'boolean' },
      { index: 147, name: 'GetStaticByteField', kind: 'byte' },
      { index: 148, name: 'GetStaticCharField', kind: 'char' },
      { index: 149, name: 'GetStaticShortField', kind: 'short' },
      { index: 150, name: 'GetStaticIntField', kind: 'int' },
      { index: 151, name: 'GetStaticLongField', kind: 'long' },
      { index: 152, name: 'GetStaticFloatField', kind: 'float' },
      { index: 153, name: 'GetStaticDoubleField', kind: 'double' },
    ];

    attachJniFunction(144, 'GetStaticFieldID', {
      onEnter(args) {
        this.env = Java.vm.getEnv();
        this.clazz = args[1];
        this.name = safeReadCString(args[2]);
        this.sig = safeReadCString(args[3]);
        this.className = jniClassName(this.env, this.clazz);
        this.shouldLog = isBuildJniClassName(this.className);
        this.caller = this.shouldLog ? nativeCaller(this) : '';
      },
      onLeave(retval) {
        if (this.shouldLog && !retval.isNull()) {
          jniStaticFieldNames[ptrKey(retval)] = {
            className: this.className,
            name: this.name,
            sig: this.sig,
          };
        }

        if (!this.shouldLog) return;
        banner('jni:GetStaticFieldID', this.className + '.' + this.name + ' sig=' + this.sig + ' => ' + retval);
        if (this.caller) console.log('caller: ' + this.caller);
      },
    });

    staticFieldGetters.forEach(function (getter) {
      attachJniFunction(getter.index, getter.name, {
        onEnter(args) {
          this.fieldId = args[2];
          this.fieldInfo = jniStaticFieldNames[ptrKey(this.fieldId)];
          this.shouldLog = !!this.fieldInfo;
          this.caller = this.shouldLog ? nativeCaller(this) : '';
        },
        onLeave(retval) {
          if (!this.shouldLog) return;

          let value = String(retval);
          if (getter.kind === 'object') value = jniObjectSummary(retval);
          else if (getter.kind === 'boolean') value = retval.toInt32() ? 'true' : 'false';
          else if (getter.kind === 'int' || getter.kind === 'byte' || getter.kind === 'char' || getter.kind === 'short') value = String(retval.toInt32());
          else if (getter.kind === 'long') value = String(retval.toString());

          banner('jni:' + getter.name, this.fieldInfo.className + '.' + this.fieldInfo.name +
            ' sig=' + this.fieldInfo.sig + ' value=' + value);
          if (this.caller) console.log('caller: ' + this.caller);
        },
      });
    });
  });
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
  attachExport('__system_property_find', {
    onEnter(args) {
      this.name = safeReadCString(args[0]);
      this.shouldLog = shouldLogProperty(this.name);
      this.caller = this.shouldLog ? nativeCaller(this) : '';
    },
    onLeave(retval) {
      if (!retval.isNull()) propInfoNames[ptrKey(retval)] = this.name;
      if (!this.shouldLog) return;
      banner('native:__system_property_find', this.name + ' => ' + retval);
      if (this.caller) console.log('caller: ' + this.caller);
    },
  });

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

  attachExport('__system_property_read_callback', {
    onEnter(args) {
      this.pi = args[0];
      this.originalCallbackPtr = args[1];
      this.cookie = args[2];
      this.knownName = propInfoNames[ptrKey(this.pi)] || '';
      this.caller = nativeCaller(this);

      if (this.knownName && shouldLogProperty(this.knownName)) {
        banner('native:__system_property_read_callback.enter', 'prop_info=' + this.pi + ' knownName=' + this.knownName);
        if (this.caller) console.log('caller: ' + this.caller);
      }

      if (!this.originalCallbackPtr || this.originalCallbackPtr.isNull()) return;

      const originalCallback = new NativeFunction(this.originalCallbackPtr, 'void', ['pointer', 'pointer', 'pointer', 'uint']);
      const caller = this.caller;

      const wrappedCallback = new NativeCallback(function (cookie, namePtr, valuePtr, serial) {
        const name = safeReadCString(namePtr);
        const value = safeReadCString(valuePtr);

        if (shouldLogProperty(name)) {
          banner('native:__system_property_read_callback', name + ' => ' + value + ' (serial=' + serial + ')');
          if (caller) console.log('caller: ' + caller);
        }

        originalCallback(cookie, namePtr, valuePtr, serial);
      }, 'void', ['pointer', 'pointer', 'pointer', 'uint']);

      propertyReadCallbacks.push(wrappedCallback);
      args[1] = wrappedCallback;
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
        if (config.logSuspiciousModules && isSuspiciousModuleName(this.path)) {
          const moduleName = basename(this.path);
          console.log('loaded-module: ' + moduleInfoByName(moduleName));
        }
        if (config.dumpSuspiciousModules && isSuspiciousModuleName(this.path)) {
          findLoadedModulesForPath(this.path).forEach((module) => {
            maybeDumpModule(module, name + ':' + this.path);
          });
        }
        if (config.logDroidGuardOffsetHooks && isSuspiciousModuleName(this.path)) {
          findLoadedModulesForPath(this.path).forEach((module) => {
            attachDroidGuardOffsetHooks(module, name + ':' + this.path);
          });
        }
      },
    });
  });

  attachExport('dlsym', {
    onEnter(args) {
      this.symbol = safeReadCString(args[1]);
      this.shouldLog = shouldLogDlsym(this.symbol);
      this.caller = this.shouldLog ? nativeCaller(this) : '';
    },
    onLeave(retval) {
      if (!this.shouldLog) return;
      banner('native:dlsym', this.symbol + ' => ' + retval);
      if (!retval.isNull()) console.log('target: ' + moduleInfoByAddress(retval));
      if (this.caller) console.log('caller: ' + this.caller);
    },
  });

  attachExport('JNI_OnLoad', {
    onEnter(args) {
      this.vm = args[0];
      this.reserved = args[1];
      this.caller = nativeCaller(this);
    },
    onLeave(retval) {
      banner('native:JNI_OnLoad', 'vm=' + this.vm + ' => ' + retval);
      if (this.caller) console.log('caller: ' + this.caller);
    },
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

  dumpAlreadyLoadedSuspiciousModules();
  attachAlreadyLoadedDroidGuardOffsetHooks();
  installJniBuildFieldHooks();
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

    function classNameOfJavaObject(value) {
      try {
        if (value === null || value === undefined) return '<null>';
        return value.getClass().getName().toString();
      } catch (e) {
        return '<class error: ' + e + '>';
      }
    }

    function isBuildClassName(className) {
      return className === 'android.os.Build' ||
        className === 'android.os.Build$VERSION' ||
        className.indexOf('android.os.Build$VERSION_') === 0;
    }

    function reflectionFieldSummary(field) {
      try {
        const declaringClass = field.getDeclaringClass().getName().toString();
        return {
          declaringClass: declaringClass,
          fieldName: field.getName().toString(),
          typeName: field.getType().getName().toString(),
          isBuildField: isBuildClassName(declaringClass),
        };
      } catch (e) {
        return {
          declaringClass: '<field error: ' + e + '>',
          fieldName: '<unknown>',
          typeName: '<unknown>',
          isBuildField: false,
        };
      }
    }

    function maybeLogBuildReflection(kind, field, target, value, includeValue) {
      if (!config.logBuildReflection) return;

      const info = reflectionFieldSummary(field);
      if (!info.isBuildField) return;

      const parts = [
        info.declaringClass + '.' + info.fieldName,
        'type=' + info.typeName,
        'targetClass=' + classNameOfJavaObject(target),
      ];

      if (includeValue) parts.push('value=' + safeToString(value));
      logJava(kind, parts.join(' '), true);
    }

    function maybeLogBuildFieldLookup(kind, clazz, fieldName, field, threw, err) {
      if (!config.logBuildReflection) return;

      let className = '<unknown>';
      try {
        className = clazz.getName().toString();
      } catch (e) {
        className = '<class error: ' + e + '>';
      }

      if (!isBuildClassName(className)) return;

      const parts = [
        className + '.' + safeToString(fieldName),
        threw ? ('threw=' + err) : ('field=' + safeToString(field)),
      ];

      logJava(kind, parts.join(' '), true);
    }

    function installBuildReflectionHooks() {
      if (!config.logBuildReflection) return;

      const Field = useClass('java.lang.reflect.Field');
      if (Field) {
        [
          ['get', 'java.lang.Object', true],
          ['getBoolean', 'java.lang.Object', true],
          ['getByte', 'java.lang.Object', true],
          ['getChar', 'java.lang.Object', true],
          ['getDouble', 'java.lang.Object', true],
          ['getFloat', 'java.lang.Object', true],
          ['getInt', 'java.lang.Object', true],
          ['getLong', 'java.lang.Object', true],
          ['getShort', 'java.lang.Object', true],
        ].forEach(function (spec) {
          const methodName = spec[0];
          if (!Field[methodName]) return;

          const overload = Field[methodName].overload(spec[1]);
          overload.implementation = function (target) {
            const ret = overload.call(this, target);
            maybeLogBuildReflection('java:BuildReflection.Field.' + methodName, this, target, ret, true);
            return ret;
          };
        });

        [
          ['set', ['java.lang.Object', 'java.lang.Object'], true],
          ['setBoolean', ['java.lang.Object', 'boolean'], true],
          ['setByte', ['java.lang.Object', 'byte'], true],
          ['setChar', ['java.lang.Object', 'char'], true],
          ['setDouble', ['java.lang.Object', 'double'], true],
          ['setFloat', ['java.lang.Object', 'float'], true],
          ['setInt', ['java.lang.Object', 'int'], true],
          ['setLong', ['java.lang.Object', 'long'], true],
          ['setShort', ['java.lang.Object', 'short'], true],
        ].forEach(function (spec) {
          const methodName = spec[0];
          if (!Field[methodName]) return;

          const overload = Field[methodName].overload.apply(Field[methodName], spec[1]);
          overload.implementation = function () {
            const args = Array.prototype.slice.call(arguments);
            maybeLogBuildReflection('java:BuildReflection.Field.' + methodName + '.before', this, args[0], args[1], true);
            return overload.apply(this, args);
          };
        });

        console.log('[java] java.lang.reflect.Field Build hooks installed');
      }

      const Class = useClass('java.lang.Class');
      if (Class) {
        const getField = Class.getField.overload('java.lang.String');
        getField.implementation = function (name) {
          let ret;
          let threw = false;
          let err;
          try {
            ret = getField.call(this, name);
          } catch (e) {
            threw = true;
            err = e;
          }
          maybeLogBuildFieldLookup('java:BuildReflection.Class.getField', this, name, ret, threw, err);
          if (threw) throw err;
          return ret;
        };

        const getDeclaredField = Class.getDeclaredField.overload('java.lang.String');
        getDeclaredField.implementation = function (name) {
          let ret;
          let threw = false;
          let err;
          try {
            ret = getDeclaredField.call(this, name);
          } catch (e) {
            threw = true;
            err = e;
          }
          maybeLogBuildFieldLookup('java:BuildReflection.Class.getDeclaredField', this, name, ret, threw, err);
          if (threw) throw err;
          return ret;
        };

        console.log('[java] java.lang.Class Build field lookup hooks installed');
      }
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

    installBuildReflectionHooks();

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
