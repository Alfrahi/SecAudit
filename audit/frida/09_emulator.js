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
globalThis.__SEC_PROP_MAP = __propMap;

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

var _ROOT_PROP_MAP = {
  'ro.debuggable': '0',
  'ro.secure': '1',
  'ro.build.tags': 'release-keys',
  'ro.build.type': 'user',
  'service.adb.root': '0',
  'ro.boot.verifiedbootstate': 'green',
  'ro.boot.flash.locked': '1',
  'ro.boot.vbmeta.device_state': 'locked'
};

var _spHooked = false;
var _fileExistsHooked = false;

function __installSystemPropertiesHook() {
  if (_spHooked) return;
  try {
    var SP = Java.use('android.os.SystemProperties');
    _spHooked = true;
    function _resolveProp(k) {
      var o = __opts();
      if (o.hideRoot && _ROOT_PROP_MAP[k] !== undefined) {
        return { kind: 'hide_root', val: _ROOT_PROP_MAP[k] };
      }
      if (o.spoof) {
        var map = __propMap();
        if (map[k] !== undefined) {
          return { kind: 'spoof_prop', val: map[k] };
        }
      }
      return null;
    }
    SP.get.overload('java.lang.String').implementation = function (k) {
      var hit = _resolveProp(k);
      if (hit) {
        if (hit.kind === 'hide_root') {
          __send('emulator', { event: 'hide_root', method: 'SystemProperties.get', prop: k, value: hit.val });
        } else {
          __send('emulator', { event: 'spoof_prop', prop: k, value: hit.val });
        }
        return hit.val;
      }
      return this.get(k);
    };
    SP.get.overload('java.lang.String', 'java.lang.String').implementation = function (k, def) {
      var hit = _resolveProp(k);
      if (hit) {
        if (hit.kind === 'hide_root') {
          __send('emulator', { event: 'hide_root', method: 'SystemProperties.get', prop: k, value: hit.val });
        } else {
          __send('emulator', { event: 'spoof_prop', prop: k, value: hit.val });
        }
        return hit.val;
      }
      return this.get(k, def);
    };
  } catch (e) {}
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

  __installSystemPropertiesHook();
}

function __hideQemuPaths(hideRootToo) {
  if (_fileExistsHooked) return;
  try {
    var F = Java.use('java.io.File');
    _fileExistsHooked = true;
    var qemuPaths = ['/dev/socket/qemud', '/dev/qemu_pipe',
                     '/system/lib/libc_malloc_debug_qemu.so', '/dev/socket/genyd',
                     '/dev/socket/baseband_genyd', '/init.qemu.rc',
                     '/system/bin/qemu-props'];
    var rootPaths = ['/system/bin/su', '/system/xbin/su', '/sbin/su',
                     '/system/sd/xbin/su', '/system/bin/failsafe/su',
                     '/data/local/su', '/data/local/bin/su', '/data/local/xbin/su',
                     '/system/app/Superuser.apk', '/sbin/.magisk',
                     '/data/adb/magisk', '/data/local/tmp/frida-server'];
    F.exists.implementation = function () {
      // __safe() invokes its callback with no receiver (AGENTS.md)
      var self = this;
      var p = __safe(function () { return self.getAbsolutePath(); }, '');
      var o = __opts();
      if (o.spoof && qemuPaths.indexOf(p) !== -1) {
        __send('emulator', { event: 'hide_path', path: p });
        return false;
      }
      if ((hideRootToo || o.hideRoot) && rootPaths.indexOf(p) !== -1) {
        __send('emulator', { event: 'hide_root', method: 'File.exists', path: p });
        return false;
      }
      return this.exists();
    };
  } catch (e) {}
}

var _acceptAllHV = null;
var _hookedTrustManagers = {};

function __getAcceptAllHostnameVerifier() {
  if (_acceptAllHV) return _acceptAllHV;
  _acceptAllHV = __safe(function () {
    if (typeof Java === 'undefined' || !Java.registerClass) return null;
    var HVInterface = Java.use('javax.net.ssl.HostnameVerifier');
    var AcceptAllHV = Java.registerClass({
      name: 'com.secaudit.frida.AcceptAllHostnameVerifier',
      implements: [HVInterface],
      methods: {
        verify: [{
          returnType: 'boolean',
          argumentTypes: ['java.lang.String', 'javax.net.ssl.SSLSession'],
          implementation: function (hostname, session) {
            __send('ssl', {
              event: 'unpin_hostname',
              verdict: true,
              outcome: 'accepted',
              host: __clip(hostname ? String(hostname) : '', 120)
            });
            return true;
          }
        }]
      }
    });
    return AcceptAllHV.$new();
  });
  return _acceptAllHV;
}

function __hookConcreteHostnameVerifier(v) {
  if (!v) return false;
  return !!__safe(function () {
    var clsName = v.$className || (v.getClass ? String(v.getClass().getName()) : '');
    if (!clsName) return false;
    var VCls = Java.use(clsName);
    if (!VCls || !VCls.verify) return false;
    var ovs = (VCls.verify.overloads && VCls.verify.overloads.length)
      ? VCls.verify.overloads
      : [VCls.verify];
    var hooked = false;
    // Fallback class-level hook applies to any connection sharing this verifier class.
    ovs.forEach(function (vov) {
      if (vov.returnType && vov.returnType.className && vov.returnType.className !== 'boolean') {
        return;
      }
      vov.implementation = function (hostname) {
        __send('ssl', {
          event: 'unpin_hostname',
          verdict: true,
          outcome: 'accepted',
          host: __clip(hostname ? String(hostname) : '', 120)
        });
        return true;
      };
      hooked = true;
    });
    return hooked;
  });
}

function __chainToArrayList(chain) {
  return __safe(function () {
    var ArrayList = Java.use('java.util.ArrayList');
    var list = ArrayList.$new();
    if (chain) {
      for (var i = 0; i < chain.length; i++) {
        list.add(chain[i]);
      }
    }
    return list;
  });
}

function __hookTrustManagerUnpin(clsName) {
  if (!clsName || _hookedTrustManagers[clsName]) return;
  try {
    var TM = Java.use(clsName);
    if (!TM || !TM.checkServerTrusted) return;
    _hookedTrustManagers[clsName] = true;
    var m = TM.checkServerTrusted;
    var ovs = (m.overloads && m.overloads.length) ? m.overloads : [m];
    ovs.forEach(function (ov) {
      var returnsList = !!(ov.returnType && ov.returnType.className === 'java.util.List');
      ov.implementation = function (chain, auth) {
        var chainLen = __safe(function () { return chain ? chain.length : 0; });
        __send('ssl', {
          event: 'unpin_accept',
          chain_len: typeof chainLen === 'number' ? chainLen : 0,
          auth: auth === undefined ? null : auth
        });
        if (returnsList) {
          return __chainToArrayList(chain);
        }
        return; // accept
      };
    });
  } catch (e) {}
}

function __applyUnpinHostnameVerifier(ov, receiver, v, host, fallbackFn) {
  if (v === null || v === undefined) {
    return ov.apply ? ov.apply(receiver, [v]) : fallbackFn.call(receiver, v);
  }
  var permissive = __getAcceptAllHostnameVerifier();
  var target = permissive || v;
  var bypassed = !!permissive;
  if (!bypassed) {
    bypassed = __hookConcreteHostnameVerifier(v);
  }
  __send('ssl', {
    event: 'unpin_hostname',
    verdict: bypassed,
    outcome: bypassed ? 'accepted' : 'unchanged',
    host: __clip(host || '', 120)
  });
  return ov.apply ? ov.apply(receiver, [target]) : fallbackFn.call(receiver, target);
}

function __unpinTLS() {
  if (!globalThis.__SEC_NATIVE_TLS_ATTACHED && typeof globalThis.__SEC_INIT_NATIVE_TLS === 'function') {
    globalThis.__SEC_INIT_NATIVE_TLS();
  }
  __hookTrustManagerUnpin('javax.net.ssl.X509TrustManager');
  __hookTrustManagerUnpin('javax.net.ssl.X509ExtendedTrustManager');
  __hookTrustManagerUnpin('com.android.org.conscrypt.TrustManagerImpl');

  try {
    var SC = Java.use('javax.net.ssl.SSLContext');
    if (SC.init && SC.init.overloads) {
      SC.init.overloads.forEach(function (ov) {
        ov.implementation = function (km, tms, sr) {
          if (tms && tms.length) {
            for (var i = 0; i < tms.length; i++) {
              var tm = tms[i];
              if (!tm) continue;
              var clsName = __safe(function () {
                return tm.$className || (tm.getClass ? String(tm.getClass().getName()) : '');
              });
              if (clsName &&
                  clsName.indexOf('java.') !== 0 &&
                  clsName.indexOf('javax.') !== 0 &&
                  clsName.indexOf('sun.') !== 0) {
                __hookTrustManagerUnpin(clsName);
              }
            }
          }
          return ov.apply(this, arguments);
        };
      });
    }
  } catch (e) {}

  try {
    var HUC = Java.use('javax.net.ssl.HttpsURLConnection');
    if (HUC.setDefaultHostnameVerifier) {
      var defSetter = HUC.setDefaultHostnameVerifier;
      var defOvs = (defSetter.overloads && defSetter.overloads.length) ? defSetter.overloads : [defSetter];
      defOvs.forEach(function (ov) {
        ov.implementation = function (v) {
          return __applyUnpinHostnameVerifier(ov, this, v, '', this.setDefaultHostnameVerifier);
        };
      });
    }
    if (HUC.setHostnameVerifier) {
      var instSetter = HUC.setHostnameVerifier;
      var instOvs = (instSetter.overloads && instSetter.overloads.length) ? instSetter.overloads : [instSetter];
      instOvs.forEach(function (ov) {
        ov.implementation = function (v) {
          var self = this;
          var host = __safe(function () {
            var u = self && self.getURL ? self.getURL() : null;
            return u ? String(u.getHost()) : '';
          }) || '';
          return __applyUnpinHostnameVerifier(ov, this, v, host, this.setHostnameVerifier);
        };
      });
    }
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
  if (!globalThis.__SEC_NATIVE_ROOT_ATTACHED && typeof globalThis.__SEC_INIT_NATIVE_ROOT === 'function') {
    globalThis.__SEC_INIT_NATIVE_ROOT();
  }
  __hideQemuPaths(true);
  __installSystemPropertiesHook();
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
