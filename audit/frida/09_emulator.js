/*
 * 09_emulator.js - environment compatibility controls.
 *
 * Default = OFF (pure observation).  Enable only when the target refuses to
 * run in the emulator and the operator has chosen to continue on-device:
 *   --spoof       report physical-device build properties
 *   --hide-root   make root-detection calls report "not rooted"
 *   --unpin       allow TLS trust failures to pass so traffic can be observed
 * The driver sets globalThis.__SEC before injecting the scripts.
 *
 * This file deliberately does NOT use the retrying __install() helper that
 * the other hooks do, for two opposite reasons:
 *   - every framework class it hooks (android.os.Build, Build$VERSION,
 *     java.lang.System, SystemProperties, java.io.File, X509TrustManager,
 *     HttpsURLConnection) is loaded with the app process, so the retry can
 *     only ever resolve on its first attempt;
 *   - the only library class, RootBeer under --hide-root, is absent from the
 *     vast majority of apps, and a 12-second retry per absent class would
 *     emit a hook_unavailable/DYN-COVERAGE-GAP finding per app that is
 *     simply clean, burying the real gaps.
 * In the spoof case there is a third reason: __spoofBuild() must replace the
 * Build.* fields *before* it reports its 'mode' event, so the spoof cannot
 * be deferred behind an async retry.
 */
var PHYS = globalThis.__SEC_PHYS || {
  MODEL: 'Redmi Note 8 Pro', MANUFACTURER: 'Xiaomi', BRAND: 'Xiaomi',
  DEVICE: 'begonia', PRODUCT: 'begonia', HARDWARE: 'mt6785', BOARD: 'mt6785',
  FINGERPRINT: 'Xiaomi/begonia/begonia:10/india-user-10-V12.0.8.0.QGGINXM:release-keys',
  ID: 'QQ3A.200805.001', HOST: 'c3-miui-devel13', TYPE: 'userdebug',
  TAGS: 'release-keys', USER: 'builder', SERIAL: 'wszpb8s00dmvrroa',
  VERSION_RELEASE: '10', VERSION_INCREMENTAL: 'V12.0.8.0.QGGINXM',
  VERSION_CODENAME: 'REL'
};

function __opts() {
  return (typeof globalThis.__SEC === 'object' && globalThis.__SEC) || {};
}

function __propMap() {
  return {
    'ro.product.model': PHYS.MODEL,
    'ro.product.manufacturer': PHYS.MANUFACTURER,
    'ro.product.brand': PHYS.BRAND,
    'ro.product.device': PHYS.DEVICE,
    'ro.product.name': PHYS.PRODUCT,
    'ro.product.board': PHYS.BOARD,
    'ro.hardware': PHYS.HARDWARE,
    'ro.build.id': PHYS.ID,
    'ro.build.display.id': PHYS.ID,
    'ro.build.fingerprint': PHYS.FINGERPRINT,
    'ro.build.host': PHYS.HOST,
    'ro.build.tags': PHYS.TAGS,
    'ro.build.type': PHYS.TYPE,
    'ro.build.user': PHYS.USER,
    'ro.build.version.release': PHYS.VERSION_RELEASE,
    'ro.build.version.incremental': PHYS.VERSION_INCREMENTAL,
    'ro.build.version.codename': PHYS.VERSION_CODENAME,
    'ro.serialno': PHYS.SERIAL,
    'ro.kernel.qemu': '0',
    'ro.boot.qemu': '0',
    'ro.dalvik.vm.native.bridge': '0',
    'ro.debuggable': '0',
    'ro.secure': '1',
    'init.svc.qemud': 'stopped',
    'init.svc.qemu-props': 'stopped'
  };
}

/**
 * Set a static Java field.  Build.* values are `static final`; reflection
 * usually needs setAccessible(), and on some ART builds only Unsafe can
 * replace a static final reference.  Try each strategy and report failure
 * instead of silently claiming the spoof worked.
 */
function __setStaticField(cls, name, value) {
  var field = null;
  try { field = cls.class.getDeclaredField(name); } catch (e) { return false; }
  try {
    field.setAccessible(true);
    field.set(null, value);
    return true;
  } catch (e) {}
  try {
    cls[name].value = value;
    return true;
  } catch (e) {}
  try {
    var Unsafe = Java.use('sun.misc.Unsafe');
    var uf = Unsafe.class.getDeclaredField('theUnsafe');
    uf.setAccessible(true);
    var unsafe = uf.get(null);
    var base = unsafe.staticFieldBase(field);
    var offset = unsafe.staticFieldOffset(field);
    if (typeof value === 'number') {
      unsafe.putInt(base, offset, value);
    } else {
      unsafe.putObject(base, offset, value);
    }
    return true;
  } catch (e) {}
  return false;
}

function __spoofBuild() {
  var B = Java.use('android.os.Build');
  var fields = ['MODEL', 'MANUFACTURER', 'BRAND', 'DEVICE', 'PRODUCT', 'HARDWARE',
                'BOARD', 'FINGERPRINT', 'ID', 'HOST', 'TYPE', 'TAGS', 'USER',
                'SERIAL'];
  fields.forEach(function (k) {
    if (PHYS[k] === undefined) return;
    var ok = __setStaticField(B, k, PHYS[k]);
    __send('emulator', { event: 'spoof', field: 'Build.' + k, value: PHYS[k], ok: ok });
  });

  try {
    var V = Java.use('android.os.Build$VERSION');
    [['RELEASE', 'VERSION_RELEASE'], ['INCREMENTAL', 'VERSION_INCREMENTAL'],
     ['CODENAME', 'VERSION_CODENAME']].forEach(function (pair) {
      if (PHYS[pair[1]] === undefined) return;
      var ok = __setStaticField(V, pair[0], PHYS[pair[1]]);
      __send('emulator', { event: 'spoof', field: 'Build.VERSION.' + pair[0],
                           value: PHYS[pair[1]], ok: ok });
    });
  } catch (e) {}

  // System.getProperty and the hidden SystemProperties API are used by many
  // SDKs in addition to direct Build.* field reads.
  try {
    var S = Java.use('java.lang.System');
    S.getProperty.overload('java.lang.String').implementation = function (k) {
      var map = __propMap();
      var m = map[k];
      if (m !== undefined) {
        __send('emulator', { event: 'spoof_prop', prop: k, value: m });
        return m;
      }
      return this.getProperty(k);
    };
  } catch (e) {}

  try {
    var SP = Java.use('android.os.SystemProperties');
    SP.get.overload('java.lang.String').implementation = function (k) {
      var map = __propMap();
      var m = map[k];
      if (m !== undefined) {
        __send('emulator', { event: 'spoof_prop', prop: k, value: m });
        return m;
      }
      return this.get(k);
    };
    SP.get.overload('java.lang.String', 'java.lang.String').implementation =
      function (k, def) {
        var map = __propMap();
        var m = map[k];
        if (m !== undefined) {
          __send('emulator', { event: 'spoof_prop', prop: k, value: m });
          return m;
        }
        return this.get(k, def);
      };
  } catch (e) {}
}

function __hideQemuPaths() {
  try {
    var F = Java.use('java.io.File');
    var paths = ['/dev/socket/qemud', '/dev/qemu_pipe',
                 '/system/lib/libc_malloc_debug_qemu.so', '/dev/socket/genyd',
                 '/dev/socket/baseband_genyd', '/init.qemu.rc',
                 '/system/bin/qemu-props'];
    F.exists.implementation = function () {
      // __safe() invokes its callback with no receiver (AGENTS.md)
      var self = this;
      var p = __safe(function () { return self.getAbsolutePath(); }, '');
      if (paths.indexOf(p) !== -1) {
        __send('emulator', { event: 'hide_path', path: p });
        return false;
      }
      return this.exists();
    };
  } catch (e) {}
}

function __unpinTLS() {
  try {
    var X509 = Java.use('javax.net.ssl.X509TrustManager');
    X509.checkServerTrusted.implementation = function (chain, auth) {
      __send('ssl', { event: 'unpin_accept', chain_len: chain.length, auth: auth });
      return; // accept
    };
  } catch (e) {}
  try {
    var HV = Java.use('javax.net.ssl.HttpsURLConnection');
    HV.setDefaultHostnameVerifier.implementation = function (v) {
      __send('ssl', { event: 'unpin_hostname' });
      return this.setDefaultHostnameVerifier(v);
    };
  } catch (e) {}
}

function __falseAll(cls, name, event) {
  try {
    var method = cls[name];
    var impl = function () {
      __send('emulator', { event: 'hide_root', method: event || name });
      return false;
    };
    if (method.overloads && method.overloads.length) {
      method.overloads.forEach(function (ov) { ov.implementation = impl; });
    } else {
      method.implementation = impl;
    }
  } catch (e) {}
}

function __hideRoot() {
  var RB = 'com.scottyab.rootbeer.RootBeer';
  try {
    var C = Java.use(RB);
    try {
      C.isRooted.overload().implementation = function () {
        __send('emulator', { event: 'hide_root', method: 'RootBeer.isRooted' });
        return false;
      };
    } catch (e) {}
    try {
      C.isRooted.overload('boolean').implementation = function (withRomManager) {
        __send('emulator', { event: 'hide_root', method: 'RootBeer.isRooted',
                             args: [!!withRomManager] });
        return false;
      };
    } catch (e) {}
    C.isRootedWithoutBusyBoxCheck.implementation = function () {
      __send('emulator', { event: 'hide_root', method: 'isRootedWithoutBusyBoxCheck' });
      return false;
    };
    // detectPotentiallyDangerousApps returns a boolean.  Calling $init here
    // executed the constructor and returned void, which is not a valid result.
    __falseAll(C, 'detectPotentiallyDangerousApps', 'detectPotentiallyDangerousApps');
    ['detectRootManagementApps', 'detectTestKeys', 'checkForSuBinary',
     'checkSuExists', 'checkForRWPaths', 'detectDangerousProps',
     'detectRootCloakingApps'].forEach(function (m) { __falseAll(C, m, m); });
  } catch (e) {}
  try {
    var RBn = Java.use('com.scottyab.rootbeer.RootBeerNative');
    RBn.checkForRoot.implementation = function (args) {
      __send('emulator', { event: 'hide_root', method: 'RootBeerNative.checkForRoot' });
      return 0;
    };
  } catch (e) {}
}

__register(function () {
  var o = __opts();
  if (o.spoof) {
    __spoofBuild();
    __hideQemuPaths();
    __send('emulator', { event: 'mode', mode: 'spoof-physical' });
  }
  if (o.hideRoot) {
    __hideRoot();
    __send('emulator', { event: 'mode', mode: 'hide-root' });
  }
  if (o.unpin) {
    __unpinTLS();
    __send('emulator', { event: 'mode', mode: 'tls-accept-all' });
  }
  if (!o.spoof && !o.hideRoot && !o.unpin) {
    __send('emulator', { event: 'mode', mode: 'observe-only' });
  }
});
