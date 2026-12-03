/* 05_root.js - root/emulator-detection inventory (detection, not evasion).
 *
 * Framework classes (ProcessBuilder, Runtime) go through the retrying
 * __install() from _util.js.  The third-party detector check below runs as
 * a single synchronous pass at bootstrap; detector libraries not yet loaded
 * at bootstrap are not retried to avoid emitting spurious missing-class
 * warnings for libraries absent from the vast majority of apps.
 */
__register(function () {
  var detectors = {
    RootBeer: 'com.scottyab.rootbeer.RootBeer',
    RootBeerNative: 'com.scottyab.rootbeer.RootBeerNative',
    RootUtil: 'eu.chainfire.supersu.RootUtil',
    CheckRoot: 'com.kimchangyoun.rootbeerSample.RootUtil',
    MagiskHide: 'com.topjohnwu.magica.Magica',
    SafetyNet: 'com.google.android.gms.safetynet.SafetyNet',
    SafetyNetClient: 'com.google.android.gms.safetynet.SafetyNetClient',
    PlayIntegrity: 'com.google.android.play.core.integrity.IntegrityManager',
    PlayIntegrityStandard: 'com.google.android.play.integrity.IntegrityManager',
    MagiskDetector: 'com.topjohnwu.magica.Magica'
  };
  for (var name in detectors) {
    try {
      var cls = Java.use(detectors[name]);
      __send('root', { event: 'detector_present', library: name, class: detectors[name] });
      if (name === 'RootBeer') {
        // Observation only: call the real implementation and report what it
        // returned.  Forcing "true" changes app behaviour and can make the
        // target abort before the rest of the hooks fire.
        try {
          cls.isRooted.overload().implementation = function () {
            var r = this.isRooted();
            __send('root', { event: 'RootBeer.isRooted', result: !!r });
            return r;
          };
        } catch (e) {}
        try {
          cls.isRooted.overload('boolean').implementation = function (withRomManager) {
            var r = this.isRooted(withRomManager);
            __send('root', { event: 'RootBeer.isRooted', args: [!!withRomManager], result: !!r });
            return r;
          };
        } catch (e) {}
      }
      if (name === 'RootBeerNative') {
        try {
          cls.checkForMagiskBinary.implementation = function () {
            var r = this.checkForMagiskBinary();
            __send('root', { event: 'RootBeerNative.checkForMagiskBinary', result: !!r });
            return r;
          };
        } catch (e) {}
      }
    } catch (e) { /* class absent - fine */ }
  }

  // ProcessBuilder / su usage is a strong "the app runs something as root" signal
  __install('java.lang.ProcessBuilder', 240, function (PB) {
    PB.start.implementation = function () {
      // __safe() invokes its callback with no receiver (AGENTS.md)
      var self = this;
      __send('root', {
        event: 'ProcessBuilder.start',
        cmd: __clip(__safe(function () { return self.command().toString(); }, ''), 120)
      });
      return this.start();
    };
  });

  var _execThreadCls = null;
  var _activeExecDepth = {};

  __install('java.lang.Thread', 2, function (T) {
    _execThreadCls = T;
  }, true);

  function _execTid() {
    if (typeof Process !== 'undefined' && Process.getCurrentThreadId) {
      try { return String(Process.getCurrentThreadId()); } catch (e) {}
    }
    return __safe(function () {
      return _execThreadCls && _execThreadCls.currentThread
        ? String(_execThreadCls.currentThread().getId())
        : null;
    }) || 'default';
  }

  function _formatCmdArray(argv) {
    return __safe(function () {
      if (!argv) return '';
      if (typeof argv.join === 'function') return String(argv.join(' '));
      var parts = [];
      for (var i = 0; i < argv.length; i++) {
        parts.push(String(argv[i]));
      }
      return parts.join(' ');
    }) || '';
  }

  __install('java.lang.Runtime', 240, function (RT) {
    function hookExec(sig, isArray) {
      try {
        var ov = RT.exec.overload.apply(RT.exec, sig);
        ov.implementation = function () {
          var tid = _execTid();
          var depth = _activeExecDepth[tid] || 0;
          // Runtime.exec overloads delegate internally (String -> String,envp,dir -> String[],envp,dir);
          // emit only for the outermost call on the thread.
          if (depth > 0) {
            return ov.apply(this, arguments);
          }
          var cmdArg = arguments[0];
          var cmdStr = isArray ? _formatCmdArray(cmdArg) : cmdArg;
          __send('root', {
            event: isArray ? 'Runtime.exec[]' : 'Runtime.exec',
            cmd: __clip(cmdStr, 120)
          });
          _activeExecDepth[tid] = depth + 1;
          try {
            return ov.apply(this, arguments);
          } finally {
            var remaining = (_activeExecDepth[tid] || 1) - 1;
            if (remaining > 0) {
              _activeExecDepth[tid] = remaining;
            } else {
              delete _activeExecDepth[tid];
            }
          }
        };
      } catch (e) {
        __send('_util', {
          event: 'installer_error',
          cls: 'java.lang.Runtime',
          method: 'exec',
          sig: sig.join(','),
          msg: String(e)
        });
      }
    }

    // Hook string and array Runtime.exec overloads (including envp and working-dir
    // parameters) without emitting environment arrays that may contain secrets.
    hookExec(['java.lang.String'], false);
    hookExec(['java.lang.String', '[Ljava.lang.String;'], false);
    hookExec(['java.lang.String', '[Ljava.lang.String;', 'java.io.File'], false);
    hookExec(['[Ljava.lang.String;'], true);
    hookExec(['[Ljava.lang.String;', '[Ljava.lang.String;'], true);
    hookExec(['[Ljava.lang.String;', '[Ljava.lang.String;', 'java.io.File'], true);
  });

  var _nameNotFoundCls = null;
  __install('android.content.pm.PackageManager$NameNotFoundException', 240, function (N) {
    _nameNotFoundCls = N;
  }, true);

  var _ROOT_PACKAGES = {
    'com.noshufou.android.su': true,
    'com.noshufou.android.su.elite': true,
    'eu.chainfire.supersu': true,
    'com.koushikdutta.superuser': true,
    'com.thirdparty.superuser': true,
    'com.yellowes.su': true,
    'com.topjohnwu.magisk': true,
    'io.github.vvb2060.magisk': true,
    'com.kingroot.kinguser': true,
    'com.kingo.root': true,
    'com.smedialink.oneclickroot': true,
    'com.zhiqupk.root.global': true,
    'com.alephzain.framaroot': true,
    'com.koushikdutta.rommanager': true,
    'com.koushikdutta.rommanager.license': true,
    'com.dimonvideo.luckypatcher': true,
    'com.chelpus.lackypatch': true,
    'com.ramdroid.appquarantine': true,
    'com.ramdroid.appquarantinepro': true,
    'com.devadvance.rootcloak': true,
    'com.devadvance.rootcloakplus': true,
    'de.robv.android.xposed.installer': true,
    'org.meowcat.edxposed.manager': true,
    'org.lsposed.manager': true,
    'com.saurik.substrate': true,
    'com.zachspong.temprootremovejb': true,
    'com.amphoras.hidemyroot': true,
    'com.amphoras.hidemyrootadfree': true,
    'com.formyhm.hideroot': true,
    'com.formyhm.hiderootPremium': true,
    'me.phh.superuser': true,
    'me.weishu.exp': true,
    're.frida.server': true
  };

  function _isRootPackage(pkg) {
    if (!pkg) return false;
    var s = String(pkg);
    if (_ROOT_PACKAGES[s]) return true;
    return /magisk|supersu|xposed|edxposed|lsposed|frida|rootcloak|substrate/i.test(s);
  }

  function _throwPackageNotFound(pkg) {
    var nnf = _nameNotFoundCls || __safe(function () {
      return Java.use('android.content.pm.PackageManager$NameNotFoundException');
    });
    if (nnf && nnf.$new) {
      throw nnf.$new(pkg);
    }
    throw new Error('NameNotFoundException: ' + pkg);
  }

  var _activePmDepth = {};

  function _extractPkgArg(arg) {
    if (arg === null || arg === undefined) return '';
    if (typeof arg === 'object') {
      var vp = __safe(function () {
        return arg.getPackageName ? String(arg.getPackageName()) : '';
      });
      if (vp) return vp;
    }
    return String(arg);
  }

  function _hookPackageManagerClass(clsName) {
    __install(clsName, 240, function (PM) {
      var methods = ['getPackageInfo', 'getApplicationInfo'];
      for (var i = 0; i < methods.length; i++) {
        (function (mName) {
          var m = PM[mName];
          if (!m || !m.overloads || !m.overloads.length) return;
          for (var j = 0; j < m.overloads.length; j++) {
            (function (ov) {
              try {
                ov.implementation = function (pkgName) {
                  var pkg = _extractPkgArg(pkgName);
                  var tid = _execTid();
                  var depth = _activePmDepth[tid] || 0;
                  if (depth === 0 && _isRootPackage(pkg)) {
                    var opts = (typeof __opts === 'function' ? __opts() : globalThis.__SEC) || {};
                    if (opts.hideRoot) {
                      __send('emulator', {
                        event: 'hide_root',
                        method: 'PackageManager.' + mName,
                        package: __clip(pkg, 120)
                      });
                      _throwPackageNotFound(pkg);
                    } else {
                      __send('root', {
                        event: 'PackageManager.' + mName,
                        cls: clsName,
                        method: mName,
                        package: __clip(pkg, 120),
                        root_check: true
                      });
                    }
                  }
                  _activePmDepth[tid] = depth + 1;
                  try {
                    return ov.apply(this, arguments);
                  } finally {
                    var remaining = (_activePmDepth[tid] || 1) - 1;
                    if (remaining > 0) {
                      _activePmDepth[tid] = remaining;
                    } else {
                      delete _activePmDepth[tid];
                    }
                  }
                };
              } catch (abstractErr) {}
            })(m.overloads[j]);
          }
        })(methods[i]);
      }
    }, true);
  }

  _hookPackageManagerClass('android.app.ApplicationPackageManager');
  _hookPackageManagerClass('android.content.pm.PackageManager');

  __install('android.os.Debug', 240, function (D) {
    ['isDebuggerConnected', 'waitingForDebugger'].forEach(function (mName) {
      var m = D[mName];
      if (!m || !m.overloads) return;
      for (var i = 0; i < m.overloads.length; i++) {
        (function (ov) {
          ov.implementation = function () {
            var rv = ov.apply(this, arguments);
            __send('root', {
              event: 'debugger_check',
              cls: 'android.os.Debug',
              method: mName,
              detected: !!rv
            });
            return rv;
          };
        })(m.overloads[i]);
      }
    });
  }, true);

  __install('com.google.android.play.core.appupdate.AppUpdateManagerFactory', 60, function (F) {
    if (!F.create || !F.create.overloads) return;
    for (var i = 0; i < F.create.overloads.length; i++) {
      (function (ov) {
        ov.implementation = function () {
          __send('root', {
            event: 'enforced_update_api',
            cls: 'com.google.android.play.core.appupdate.AppUpdateManagerFactory',
            method: 'create'
          });
          return ov.apply(this, arguments);
        };
      })(F.create.overloads[i]);
    }
  }, true);
});

// ---------------- Native libc root / anti-tamper observation & hiding -------
__registerNative(function () {
  var _nativeRootInitDone = false;
  var _hookedLibcAddrs = {};
  var _seenProbes = {};
  var _seenStrstr = {};
  var _fakeAbsentPtr = null;
  var _errnoFn = null;

  var _ROOT_PATH_RE = /(?:^|\/)(?:su|busybox|daemonsu|supersu|magisk|magiskhide|magiskpolicy|resetprop|zygisk|frida-server|frida-agent|frida)(?:$|\/)|\/sbin\/\.magisk|\/data\/adb\/(?:magisk|modules|ksu)|\/cache\/\.disable_magisk|\/dev\/\.magisk|Superuser\.apk|eu\.chainfire\.supersu|com\.topjohnwu\.magisk|\/debug_ramdisk|re\.frida\.server|linjector|gum-js-loop|libfrida|XposedBridge|edxposed|lsposed|cydia\/substrate/i;
  var _QEMU_PATH_RE = /^\/(?:dev\/socket\/qemud|dev\/qemu_pipe|system\/lib(?:64)?\/libc_malloc_debug_qemu\.so|dev\/socket\/genyd|dev\/socket\/baseband_genyd|init\.qemu\.rc|system\/bin\/qemu-props)$/i;

  var _ROOT_PROP_MAP = {
    'ro.debuggable': '0',
    'ro.secure': '1',
    'ro.build.tags': 'release-keys',
    'ro.build.type': 'user',
    'service.adb.root': '0',
    'ro.boot.verifiedbootstate': 'green',
    'ro.boot.flash.locked': '1',
    'ro.boot.vbmeta.device_state': 'locked',
    'sys.oem_unlock_allowed': '0',
    'ro.kernel.qemu': '0',
    'ro.boot.qemu': '0'
  };

  function _secOpts() {
    return (typeof __opts === 'function' ? __opts() : globalThis.__SEC) || {};
  }

  function _classifyCheckedPath(p) {
    if (!p || p.indexOf('/proc/') === 0) return null;
    if (_ROOT_PATH_RE.test(p)) return 'root';
    if (_QEMU_PATH_RE.test(p)) return 'qemu';
    return null;
  }

  function _getFakeAbsentPtr() {
    if (!_fakeAbsentPtr) {
      _fakeAbsentPtr = __allocCStr('/data/local/tmp/__secaudit_absent__');
    }
    return _fakeAbsentPtr;
  }

  function _setErrnoEnoent() {
    if (!_errnoFn || typeof Memory === 'undefined' || typeof Memory.writeS32 !== 'function') return;
    __safe(function () {
      var ep = _errnoFn();
      if (ep && !__isNullPtr(ep)) Memory.writeS32(ep, 2); // ENOENT = 2
    });
  }

  function _attachLibc(addr, label, callbacks) {
    if (!addr || __isNullPtr(addr)) return false;
    if (typeof Interceptor === 'undefined' || typeof Interceptor.attach !== 'function') return false;
    var key = String(addr);
    if (_hookedLibcAddrs[key]) return true;
    _hookedLibcAddrs[key] = true;
    try {
      Interceptor.attach(addr, callbacks);
      return true;
    } catch (e) {
      delete _hookedLibcAddrs[key];
      __send('_util', { event: 'installer_error', cls: label, msg: String(e) });
      return false;
    }
  }

  function _hookLibcPathFn(mod, sym, pathArgIdx, isPtrRet) {
    var addr = __findExport(mod, sym);
    if (!addr) return;
    _attachLibc(addr, 'libc.so:' + sym, {
      onEnter: function (args) {
        var p = __readCStr(args[pathArgIdx], 256);
        var kind = _classifyCheckedPath(p);
        if (!kind) return;
        var opts = _secOpts();
        if (kind === 'root' && opts.hideRoot) {
          this._hideKind = 'hide_root';
          this._hidePath = p;
          var fakePtr = _getFakeAbsentPtr();
          if (fakePtr) args[pathArgIdx] = fakePtr;
        } else if (kind === 'qemu' && opts.spoof) {
          this._hideKind = 'hide_path';
          this._hidePath = p;
          var fakeQemuPtr = _getFakeAbsentPtr();
          if (fakeQemuPtr) args[pathArgIdx] = fakeQemuPtr;
        } else if (kind === 'root') {
          var probeKey = sym + ':' + p;
          if (!_seenProbes[probeKey]) {
            _seenProbes[probeKey] = true;
            __send('root', {
              event: 'native_root_probe',
              cls: 'libc.so',
              method: sym,
              symbol: sym,
              path: __clip(p, 120),
              hidden: false
            });
          }
        } else if (kind === 'qemu') {
          var qemuKey = sym + ':' + p;
          if (!_seenProbes[qemuKey]) {
            _seenProbes[qemuKey] = true;
            __send('root', {
              event: 'emulator_probe',
              cls: 'libc.so',
              method: sym,
              symbol: sym,
              path: __clip(p, 120),
              hidden: false
            });
          }
        }
      },
      onLeave: function (retval) {
        if (!this._hideKind) return;
        if (isPtrRet) {
          retval.replace(ptr(0));
        } else {
          retval.replace(ptr(-1));
        }
        _setErrnoEnoent();
        __send('emulator', {
          event: this._hideKind,
          method: 'libc.' + sym,
          path: __clip(this._hidePath, 120)
        });
      }
    });
  }

  var _STRONG_STRSTR_RE = /frida|libfrida|gum-js-loop|linjector|magisk|zygisk|riru|lsposed|edxposed|xposed|substrate|supersu|superuser|tracerpid|test-keys|\/system\/x?bin\/su|\/sbin\/su/i;

  function _hookStrstr(mod) {
    var opts = _secOpts();
    if (!opts.hideRoot) return;
    var addr = __findExport(mod, 'strstr');
    if (!addr) return;
    _attachLibc(addr, 'libc.so:strstr', {
      onEnter: function (args) {
        if (!_secOpts().hideRoot) return;
        var needle = __readCStr(args[1], 64);
        if (!needle) return;
        var matched = false;
        if (_STRONG_STRSTR_RE.test(needle)) {
          matched = true;
        } else if (needle === '/su') {
          matched = true;
        } else if (needle === 'su') {
          var hay = __readCStr(args[0], 256);
          if (hay && /(?:^|[\/\s:])su(?:$|[\/\s:])|\/x?bin\/su/i.test(hay)) {
            matched = true;
          }
        }
        if (matched) {
          this._hideStrstrNeedle = needle;
        }
      },
      onLeave: function (retval) {
        if (!this._hideStrstrNeedle || __isNullPtr(retval)) return;
        var needle = this._hideStrstrNeedle;
        if (/tracerpid/i.test(needle)) {
          var matchedText = __readCStr(retval, 24);
          if (/^tracerpid:\s*0\b/i.test(matchedText)) {
            return;
          }
        }
        retval.replace(ptr(0));
        if (!_seenStrstr[needle]) {
          _seenStrstr[needle] = true;
          __send('emulator', {
            event: 'hide_root',
            method: 'libc.strstr',
            indicator: __clip(needle, 64)
          });
        }
      }
    });
  }

  function _hookSystemPropertyGet(mod) {
    var addr = __findExport(mod, '__system_property_get');
    if (!addr) return;
    _attachLibc(addr, 'libc.so:__system_property_get', {
      onEnter: function (args) {
        this._propName = __readCStr(args[0], 96);
        this._propValPtr = args[1];
      },
      onLeave: function (retval) {
        var prop = this._propName;
        if (!prop) return;
        var opts = _secOpts();
        var spoofMap = (typeof globalThis.__SEC_PROP_MAP === 'function') ? (globalThis.__SEC_PROP_MAP() || {}) : {};
        var replacement = null;
        var evType = null;
        if (opts.hideRoot && _ROOT_PROP_MAP[prop] !== undefined) {
          replacement = _ROOT_PROP_MAP[prop];
          evType = 'hide_root';
        } else if (opts.spoof && spoofMap[prop] !== undefined) {
          replacement = spoofMap[prop];
          evType = 'spoof_prop';
        }
        if (replacement !== null && this._propValPtr && !__isNullPtr(this._propValPtr)) {
          var safeVal = String(replacement).slice(0, 91);
          __writeCStr(this._propValPtr, safeVal);
          retval.replace(ptr(safeVal.length));
          if (evType === 'hide_root') {
            __send('emulator', {
              event: 'hide_root',
              method: 'libc.__system_property_get',
              prop: prop,
              value: safeVal
            });
          } else {
            __send('emulator', {
              event: 'spoof_prop',
              method: 'libc.__system_property_get',
              prop: prop,
              value: safeVal
            });
          }
        } else if (!opts.hideRoot && _ROOT_PROP_MAP[prop] !== undefined) {
          var isQemuProp = (prop === 'ro.kernel.qemu' || prop === 'ro.boot.qemu');
          var pKey = '__system_property_get:' + prop;
          if (!_seenProbes[pKey] && !(isQemuProp && opts.spoof)) {
            _seenProbes[pKey] = true;
            __send('root', {
              event: isQemuProp ? 'emulator_probe' : 'native_root_probe',
              cls: 'libc.so',
              method: '__system_property_get',
              symbol: '__system_property_get',
              prop: prop,
              hidden: false
            });
          }
        }
      }
    });
  }

  function _inspectLibcModule(mod) {
    if (!mod || !mod.name) return;
    if (mod.name.toLowerCase().indexOf('libc.so') === -1) return;
    var errnoAddr = __findExport(mod, '__errno');
    if (errnoAddr && typeof NativeFunction !== 'undefined' && !_errnoFn) {
      _errnoFn = __safe(function () { return new NativeFunction(errnoAddr, 'pointer', []); });
    }
    var pathSpecs = [
      ['openat', 1, false],
      ['openat64', 1, false],
      ['__openat', 1, false],
      ['open', 0, false],
      ['open64', 0, false],
      ['access', 0, false],
      ['faccessat', 1, false],
      ['stat', 0, false],
      ['stat64', 0, false],
      ['lstat', 0, false],
      ['lstat64', 0, false],
      ['fstatat', 1, false],
      ['fstatat64', 1, false],
      ['__fstatat', 1, false],
      ['fopen', 0, true]
    ];
    for (var i = 0; i < pathSpecs.length; i++) {
      _hookLibcPathFn(mod, pathSpecs[i][0], pathSpecs[i][1], pathSpecs[i][2]);
    }
    _hookStrstr(mod);
    _hookSystemPropertyGet(mod);
  }

  function _initNativeRootHooks() {
    if (_nativeRootInitDone) return;
    if (typeof Module === 'undefined' && typeof Process === 'undefined') return;
    _nativeRootInitDone = true;
    globalThis.__SEC_NATIVE_ROOT_ATTACHED = true;
    __watchModules(
      function (m) { return !!(m && m.name && m.name.toLowerCase().indexOf('libc.so') !== -1); },
      _inspectLibcModule,
      ['libc.so']
    );
  }

  globalThis.__SEC_INIT_NATIVE_ROOT = _initNativeRootHooks;
  _initNativeRootHooks();
});
