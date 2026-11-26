/*
 * Shared Frida helpers for SecAudit hooks.
 *
 * Frida injects the `Java` bridge only once the target process has initialised
 * its ART runtime, so every installer registered here is invoked from a polling
 * loop that starts as soon as `Java.available` becomes true.
 */
var __INSTALLERS = [];

function __register(fn) {
  __INSTALLERS.push(fn);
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

function __safe(fn) {
  try { return fn(); } catch (e) { return null; }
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

var SENSITIVE = /token|password|passwd|pwd|secret|pin|otp|cvv|pan|key|auth|bearer|credential|session|cookie/i;
// NOTE: hooks never emit a secret *value* - only flags, lengths and types
// (see AGENTS.md).  There is deliberately no value-masking helper here: if a
// hook ever needs to reference a credential shape, report a flag/length instead.

var ALLOWLISTED_HOSTS = ['localhost', '127.0.0.1', '10.0.2.2', 'schemas.android.com', 'www.w3.org', 'schemas.xmlsoap.org'];

function __stripQuery(u) {
  if (!u) return '';
  var s = String(u);
  var q = s.indexOf('?');
  return q !== -1 ? s.substring(0, q) : s;
}

function __extractHost(u) {
  if (!u) return '';
  var s = String(u);
  var m = s.match(/^[a-z]+:\/\/([^/:]+)/i);
  return m ? m[1] : '';
}

function __hostClass(h) {
  if (!h) return 'unknown';
  var lh = h.toLowerCase();
  for (var i = 0; i < ALLOWLISTED_HOSTS.length; i++) {
    if (lh === ALLOWLISTED_HOSTS[i] || lh.endsWith('.' + ALLOWLISTED_HOSTS[i])) {
      return 'allowlisted';
    }
  }
  return 'standard';
}

function __javaReady(fn) {
  return function () { __perf(fn); };
}

/*
 * Exported: __boot() must be called LAST, after every __register() has run.
 */
function __boot() {
  var tries = 0;
  __send('_util', { event: 'bootstrap', installers: __INSTALLERS.length });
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
