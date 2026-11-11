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
function __maskKey(v) {
  if (!v) return '[REDACTED]';
  return String(v).replace(/^.{6}/, '[REDACTED]');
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
