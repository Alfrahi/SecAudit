/* _util_ios.js - Bootstrap & helper primitives for Frida iOS Objective-C / C hooks.
 *
 * Uses ObjC.available / ObjC.classes / Module.findExportByName and forwards
 * events via SecAudit's __send() channel. Never emits secret values.
 */
var __IOS_INSTALLERS = [];
function __register(fn) { __IOS_INSTALLERS.push(fn); }

function __safe(fn) {
  try { return fn(); } catch (e) { return null; }
}

function __clip(v, n) {
  if (v === null || v === undefined) return v;
  var s = String(v);
  if (s.length > n) s = s.slice(0, n) + '...[+len ' + s.length + ']';
  return s;
}

var SENSITIVE = /token|password|passwd|pwd|secret|pin|otp|cvv|pan|key|auth|bearer|credential|session|cookie/i;
var ALLOWLISTED_HOSTS = ['localhost', '127.0.0.1', '::1'];

function __stripQuery(u) {
  if (!u) return '';
  var s = String(u);
  var q = s.indexOf('?');
  return q !== -1 ? s.substring(0, q) : s;
}

function __extractHost(u) {
  if (!u) return '';
  var m = String(u).match(/^[a-z]+:\/\/([^/:]+)/i);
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

function __send(hook, data) {
  try {
    var payload = JSON.parse(JSON.stringify(data));
    send({ hook: hook, ts: Date.now(), data: payload });
  } catch (e) {
    send({ hook: '_util', ts: Date.now(), data: { event: 'send_error', msg: String(e) } });
  }
}

function __install(clsName, fn, optional) {
  if (typeof ObjC === 'undefined' || !ObjC.available) {
    if (!optional) {
      __send('_util', { event: 'hook_unavailable', cls: clsName });
    }
    return;
  }
  var cls = ObjC.classes ? ObjC.classes[clsName] : null;
  if (!cls) {
    if (!optional) {
      __send('_util', { event: 'hook_unavailable', cls: clsName });
    }
    return;
  }
  try {
    fn(cls);
  } catch (e) {
    __send('_util', { event: 'installer_error', cls: clsName, msg: String(e) });
  }
}

function __boot() {
  __send('_util', { event: 'bootstrap', installers: __IOS_INSTALLERS.length });
  if (typeof ObjC === 'undefined' || !ObjC.available) {
    __send('_util', { event: 'objc_unavailable' });
    return;
  }
  for (var i = 0; i < __IOS_INSTALLERS.length; i++) {
    try { __IOS_INSTALLERS[i](); } catch (e) {
      __send('_util', { event: 'installer_error', msg: String(e) });
    }
  }
  __send('_util', { event: 'installed', count: __IOS_INSTALLERS.length });
}
