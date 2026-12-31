/* _util_ios.js - Bootstrap & helper primitives for Frida iOS Objective-C / C hooks.
 *
 * Uses ObjC.available / ObjC.classes / Module.findExportByName and forwards
 * events via SecAudit's __send() channel. Never emits secret values.
 */
var __IOS_INSTALLERS = [];
function __register(fn) { __IOS_INSTALLERS.push(fn); }

function __safe(fn, fallback) {
  try { return fn(); } catch (e) { return arguments.length >= 2 ? fallback : null; }
}

function __clip(v, n) {
  if (v === null || v === undefined) return v;
  var s = String(v);
  if (s.length > n) s = s.slice(0, n) + '...[+len ' + s.length + ']';
  return s;
}

var SENSITIVE = /token|password|passwd|pwd|secret|pin|otp|cvv|pan|key|auth|bearer|credential|session|cookie/i;
var ALLOWLISTED_HOSTS = ['localhost', '127.0.0.1', '::1'];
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
