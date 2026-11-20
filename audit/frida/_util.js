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

function __send(hook, data) {
  try {
    send({ hook: hook, ts: Date.now(), data: JSON.parse(JSON.stringify(data)) });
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
