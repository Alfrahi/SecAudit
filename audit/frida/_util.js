/*
 * Shared Frida helpers for SecAudit hooks.
 *
 * Frida injects the `Java` bridge only once the target process has initialised
 * its ART runtime, so every installer registered here is invoked from a polling
 * loop that starts as soon as `Java.available` becomes true.
 */
var __INSTALLERS = [];
var __NATIVE_INSTALLERS = [];

function __register(fn) {
  __INSTALLERS.push(fn);
}

function __registerNative(fn) {
  __NATIVE_INSTALLERS.push(fn);
}

var _FW_FRAME_PREFIXES = [
  'dalvik.',
  'java.',
  'javax.',
  'sun.',
  'libcore.',
  'com.android.',
  'android.',
  'androidx.',
  'kotlin.',
  'kotlinx.',
  'okhttp3.',
  'com.squareup.',
  'retrofit2.',
  'com.google.gson.',
  'org.apache.',
  'org.json.',
  'org.w3c.',
  'org.xml.',
  'junit.',
];

function _isFrameworkFrame(clsName) {
  if (!clsName) return true;
  for (var i = 0; i < _FW_FRAME_PREFIXES.length; i++) {
    if (clsName.indexOf(_FW_FRAME_PREFIXES[i]) === 0) return true;
  }
  return false;
}

var _ThreadCls = null;

__register(function () {
  __install('java.lang.Thread', 2, function (T) { _ThreadCls = T; }, true);
});

/*
 * Capture the first non-framework Java/Kotlin caller frame for runtime join correlation.
 * Reports class/method names only — never secret values or parameters.
 */
function __caller(targetCls) {
  return __safe(function () {
    if (typeof Java === 'undefined' || !Java.available) return null;
    var Thread = _ThreadCls;
    if (!Thread && Java.use) {
      Thread = __safe(function () { return Java.use('java.lang.Thread'); });
      if (Thread) _ThreadCls = Thread;
    }
    if (!Thread || !Thread.currentThread) return null;
    var th = Thread.currentThread();
    if (!th || !th.getStackTrace) return null;
    var frames = th.getStackTrace();
    if (!frames || !frames.length) return null;
    var passedTarget = !targetCls;
    for (var i = 0; i < frames.length; i++) {
      var fr = frames[i];
      if (!fr) continue;
      var clsName = String(fr.getClassName ? fr.getClassName() : '');
      var methodName = String(fr.getMethodName ? fr.getMethodName() : '');
      if (!clsName) continue;
      if (!passedTarget && targetCls && (clsName === targetCls || clsName.indexOf(targetCls + '$') === 0)) {
        passedTarget = true;
        continue;
      }
      if (clsName === 'dalvik.system.VMStack' || clsName === 'java.lang.Thread') continue;
      if (_isFrameworkFrame(clsName)) continue;
      if (methodName && methodName.indexOf('_frida') === 0) continue;
      return { caller_cls: clsName, caller_method: methodName };
    }
    return null;
  });
}

function __send(hook, data) {
  try {
    var payload = JSON.parse(JSON.stringify(data));
    if (
      payload &&
      typeof payload === 'object' &&
      !Array.isArray(payload) &&
      hook !== '_util' &&
      hook !== 'emulator' &&
      !(hook === 'logs' && !payload.contains_sensitive) &&
      !payload.caller_cls
    ) {
      var frame = __caller(payload.cls || '');
      if (frame && frame.caller_cls) {
        payload.caller_cls = frame.caller_cls;
        if (frame.caller_method && !payload.caller_method) {
          payload.caller_method = frame.caller_method;
        }
      }
    }
    send({ hook: hook, ts: Date.now(), data: payload });
  } catch (e) {
    try { send({ hook: hook, ts: Date.now(), data: { error: String(e) } }); } catch (e2) {}
  }
}

function __safe(fn, fallback) {
  try { return fn(); } catch (e) { return arguments.length >= 2 ? fallback : null; }
}

/*
 * Retry a class hook until ART has loaded the class.
 *
 * The app normally loads a hooked class *after* our installer has run (the
 * app calls it from its own code), so a bare `Java.use()` fails silently and
 * the hook never runs - "absent evidence" must not look like "absent
 * behaviour".  This lives in _util.js so every hook shares one retry budget
 * and one failure report (`hook_unavailable`).  Optional library hooks pass
 * `optional=true` to suppress unavailable reporting when absent.
 */
function __install(name, attempts, apply) {
  var optional = arguments[3];
  var cls = __safe(function () { return Java.use(name); });
  if (cls) {
    try {
      apply(cls);
    } catch (e) {
      __send('_util', { event: 'installer_error', cls: name, msg: String(e) });
    }
    return;
  }
  if (attempts <= 0) {
    if (!optional) {
      __send('_util', { event: 'hook_unavailable', cls: name });
    }
    return;
  }
  setTimeout(function () {
    __perf(function () { __install(name, attempts - 1, apply, optional); });
  }, 50);
}

// Force Java.perform context without nesting (Frida friendly)
function __perf(fn) {
  if (typeof Java !== 'undefined' && Java.perform) {
    Java.perform(fn);
  } else {
    fn();
  }
}

// Truncate anything printable, mask long secrets
function __clip(v, n) {
  if (v === null || v === undefined) return v;
  var s = String(v);
  if (s.length > n) s = s.slice(0, n) + '...[+len ' + s.length + ']';
  return s;
}

var SENSITIVE = /token|password|passwd|pwd|passphrase|mnemonic|recovery_phrase|seed_phrase|jwt|secret|pin|otp|cvv|pan|key|auth|bearer|credential|session|cookie/i;
// NOTE: hooks never emit a secret *value* - only flags, lengths and types
// (see AGENTS.md).  There is deliberately no value-masking helper here: if a
// hook ever needs to reference a credential shape, report a flag/length instead.

var ALLOWLISTED_HOSTS = ['localhost', '127.0.0.1', '::1', '10.0.2.2', 'schemas.android.com', 'www.w3.org', 'schemas.xmlsoap.org'];
var _URL_SCHEME_RE = /^[a-z][a-z0-9+.-]*$/i;

function __stripQuery(u) {
  if (!u) return '';
  var s = String(u).replace(/^\s+/, '');
  var h = s.indexOf('#');
  if (h !== -1) s = s.substring(0, h);
  var q = s.indexOf('?');
  if (q !== -1) s = s.substring(0, q);
  var schemeIdx = s.indexOf('://');
  if (schemeIdx !== -1 && _URL_SCHEME_RE.test(s.substring(0, schemeIdx))) {
    var authStart = schemeIdx + 3;
    var slashIdx = s.indexOf('/', authStart);
    var bsIdx = s.indexOf('\\', authStart);
    var authEnd = s.length;
    if (slashIdx !== -1 && slashIdx < authEnd) authEnd = slashIdx;
    if (bsIdx !== -1 && bsIdx < authEnd) authEnd = bsIdx;
    var authority = s.substring(authStart, authEnd);
    var atIdx = authority.lastIndexOf('@');
    if (atIdx !== -1) {
      s = s.substring(0, authStart) + authority.substring(atIdx + 1) + s.substring(authEnd);
    }
  }
  return s;
}

function __extractHost(u) {
  if (!u) return '';
  var s = String(u).replace(/^\s+/, '');
  var h = s.indexOf('#');
  if (h !== -1) s = s.substring(0, h);
  var q = s.indexOf('?');
  if (q !== -1) s = s.substring(0, q);
  var schemeIdx = s.indexOf('://');
  if (schemeIdx === -1 || !_URL_SCHEME_RE.test(s.substring(0, schemeIdx))) return '';
  var authStart = schemeIdx + 3;
  var slashIdx = s.indexOf('/', authStart);
  var bsIdx = s.indexOf('\\', authStart);
  var authEnd = s.length;
  if (slashIdx !== -1 && slashIdx < authEnd) authEnd = slashIdx;
  if (bsIdx !== -1 && bsIdx < authEnd) authEnd = bsIdx;
  var authority = s.substring(authStart, authEnd);
  if (!authority) return '';
  var atIdx = authority.lastIndexOf('@');
  var hostPort = atIdx !== -1 ? authority.substring(atIdx + 1) : authority;
  if (!hostPort) return '';
  if (hostPort.charAt(0) === '[') {
    var closeBracket = hostPort.indexOf(']');
    if (closeBracket === -1) return '';
    return hostPort.substring(0, closeBracket + 1);
  }
  var colonIdx = hostPort.indexOf(':');
  return colonIdx !== -1 ? hostPort.substring(0, colonIdx) : hostPort;
}

function __hostClass(h) {
  if (!h) return 'unknown';
  var lh = String(h).toLowerCase();
  if (lh.length >= 2 && lh.charAt(0) === '[' && lh.charAt(lh.length - 1) === ']') {
    lh = lh.substring(1, lh.length - 1);
  }
  for (var i = 0; i < ALLOWLISTED_HOSTS.length; i++) {
    var entry = ALLOWLISTED_HOSTS[i];
    if (lh === entry || (entry === 'localhost' && lh.endsWith('.localhost'))) {
      return 'allowlisted';
    }
  }
  return 'standard';
}

function __javaReady(fn) {
  return function () { __perf(fn); };
}

function __isNullPtr(p) {
  if (p === null || p === undefined || p === 0) return true;
  if (typeof p === 'object' && typeof p.isNull === 'function') return !!p.isNull();
  var s = String(p);
  return s === '0x0' || s === '0' || s === 'NULL';
}

function __toInt32(v) {
  if (typeof v === 'number') return v | 0;
  if (v && typeof v.toInt32 === 'function') return v.toInt32();
  var n = Number(v);
  return isNaN(n) ? 0 : (n | 0);
}

function __readCStr(p, maxLen) {
  if (__isNullPtr(p)) return '';
  if (typeof p === 'string') return maxLen && p.length > maxLen ? p.slice(0, maxLen) : p;
  return __safe(function () {
    if (typeof p.readCString === 'function') {
      return maxLen ? p.readCString(maxLen) : p.readCString();
    }
    if (typeof Memory !== 'undefined') {
      if (typeof Memory.readCString === 'function') {
        return maxLen ? Memory.readCString(p, maxLen) : Memory.readCString(p);
      }
      if (typeof Memory.readUtf8String === 'function') {
        return maxLen ? Memory.readUtf8String(p, maxLen) : Memory.readUtf8String(p);
      }
    }
    return '';
  }) || '';
}

function __writeCStr(p, str) {
  if (__isNullPtr(p)) return false;
  return !!__safe(function () {
    if (typeof p.writeUtf8String === 'function') {
      p.writeUtf8String(str);
      return true;
    }
    if (typeof Memory !== 'undefined' && typeof Memory.writeUtf8String === 'function') {
      Memory.writeUtf8String(p, str);
      return true;
    }
    return false;
  });
}

function __allocCStr(str) {
  return __safe(function () {
    if (typeof Memory !== 'undefined' && typeof Memory.allocUtf8String === 'function') {
      return Memory.allocUtf8String(str);
    }
    return null;
  });
}

function __findExport(mod, symName) {
  var addr = __safe(function () {
    if (mod && typeof mod.findExportByName === 'function') {
      return mod.findExportByName(symName);
    }
    if (typeof Module !== 'undefined' && typeof Module.findExportByName === 'function') {
      var modName = mod ? (mod.name || null) : null;
      return Module.findExportByName(modName, symName);
    }
    if (mod && typeof mod.getExportByName === 'function') {
      return mod.getExportByName(symName);
    }
    return null;
  });
  return __isNullPtr(addr) ? null : addr;
}

var _moduleWatchers = [];
var _moduleObserverInstalled = false;
var _dlopenObserverInstalled = false;

function _notifyModuleWatchers(mod) {
  if (!mod || !mod.name) return;
  for (var i = 0; i < _moduleWatchers.length; i++) {
    var w = _moduleWatchers[i];
    try {
      if (!w.matchFn || w.matchFn(mod)) {
        w.onModuleFn(mod);
      }
    } catch (e) {
      __send('_util', { event: 'installer_error', cls: mod.name, msg: String(e) });
    }
  }
}

function _ensureModuleObserver() {
  if (!_moduleObserverInstalled && typeof Process !== 'undefined' && typeof Process.attachModuleObserver === 'function') {
    _moduleObserverInstalled = true;
    try {
      Process.attachModuleObserver({
        onAdded: function (mod) {
          _notifyModuleWatchers(mod);
        }
      });
      return;
    } catch (e) {
      _moduleObserverInstalled = false;
    }
  }
  if (_dlopenObserverInstalled || _moduleObserverInstalled) return;
  if (typeof Interceptor === 'undefined' || typeof Interceptor.attach !== 'function') return;
  _dlopenObserverInstalled = true;
  var dlSyms = ['android_dlopen_ext', 'dlopen'];
  for (var i = 0; i < dlSyms.length; i++) {
    var sym = dlSyms[i];
    var addr = __findExport(null, sym);
    if (!addr) continue;
    try {
      Interceptor.attach(addr, {
        onEnter: function (args) {
          this._dlPath = __readCStr(args[0], 256);
        },
        onLeave: function (retval) {
          var libPath = this._dlPath;
          if (__isNullPtr(retval) || !libPath) return;
          var slash = libPath.lastIndexOf('/');
          var baseName = slash !== -1 ? libPath.slice(slash + 1) : libPath;
          var mod = __safe(function () {
            if (typeof Process !== 'undefined' && typeof Process.findModuleByName === 'function') {
              return Process.findModuleByName(baseName) || Process.findModuleByName(libPath);
            }
            return null;
          });
          if (mod) {
            _notifyModuleWatchers(mod);
          } else {
            _notifyModuleWatchers({ name: baseName, path: libPath, base: retval });
          }
        }
      });
    } catch (e) {}
  }
}

function __watchModules(matchFn, onModuleFn, knownNames) {
  _moduleWatchers.push({ matchFn: matchFn, onModuleFn: onModuleFn });
  var seen = {};
  if (typeof Process !== 'undefined' && typeof Process.enumerateModules === 'function') {
    var mods = __safe(function () { return Process.enumerateModules(); }) || [];
    for (var i = 0; i < mods.length; i++) {
      var m = mods[i];
      if (!m || !m.name) continue;
      var k = String(m.name) + '@' + String(m.base || '');
      if (seen[k]) continue;
      seen[k] = true;
      try {
        if (!matchFn || matchFn(m)) onModuleFn(m);
      } catch (e) {
        __send('_util', { event: 'installer_error', cls: m.name, msg: String(e) });
      }
    }
  }
  if (knownNames && typeof Process !== 'undefined' && typeof Process.findModuleByName === 'function') {
    for (var j = 0; j < knownNames.length; j++) {
      var nm = knownNames[j];
      var found = __safe(function () { return Process.findModuleByName(nm); });
      if (!found || !found.name) continue;
      var fk = String(found.name) + '@' + String(found.base || '');
      if (seen[fk]) continue;
      seen[fk] = true;
      try {
        if (!matchFn || matchFn(found)) onModuleFn(found);
      } catch (e2) {
        __send('_util', { event: 'installer_error', cls: found.name, msg: String(e2) });
      }
    }
  }
  _ensureModuleObserver();
}

/*
 * Exported: __boot() must be called LAST, after every __register() has run.
 */
function __boot() {
  var tries = 0;
  __send('_util', { event: 'bootstrap', installers: __INSTALLERS.length, native_installers: __NATIVE_INSTALLERS.length });
  for (var ni = 0; ni < __NATIVE_INSTALLERS.length; ni++) {
    try { __NATIVE_INSTALLERS[ni](); } catch (ne) {
      __send('_util', { event: 'installer_error', msg: String(ne) });
    }
  }
  function poll() {
    if (typeof Java !== 'undefined' && Java.available) {
      try {
        Java.perform(function () {
          for (var i = 0; i < __INSTALLERS.length; i++) {
            try { __INSTALLERS[i](); } catch (e) {
              __send('_util', { event: 'installer_error', msg: String(e) });
            }
          }
        });
        __send('_util', { event: 'installed', count: __INSTALLERS.length });
      } catch (e) {
        __send('_util', { event: 'perform_error', msg: String(e) });
      }
    } else if (tries++ < 600) {
      setTimeout(poll, 50);
    } else {
      __send('_util', { event: 'java_never_available' });
    }
  }
  setTimeout(poll, 20);
}
