/* ContentProvider write/stream mutations and ContextWrapper.openFileOutput file modes.
 * Reports sanitized URIs, ContentValues key names/counts, and mode flags — never values.
 */
__register(function () {
  function _scanContentValues(cv) {
    var info = { key_count: 0, sensitive_keys: false };
    if (!cv) return info;
    var keys = __safe(function () {
      var ks = cv.keySet();
      return ks ? ks.toArray() : null;
    });
    if (keys) {
      info.key_count = keys.length;
      for (var i = 0; i < keys.length; i++) {
        if (SENSITIVE.test(String(keys[i]))) {
          info.sensitive_keys = true;
          break;
        }
      }
    }
    return info;
  }

  function _schemeOf(uriStr) {
    var s = String(uriStr || '');
    var idx = s.indexOf(':');
    return idx > 0 ? s.slice(0, idx).toLowerCase() : '';
  }

  function _hookResolverWrite(CR, methodName) {
    if (!CR[methodName] || !CR[methodName].overloads) return;
    var ovs = CR[methodName].overloads;
    for (var i = 0; i < ovs.length; i++) {
      (function (ov) {
        ov.implementation = function () {
          var self = this;
          var args = Array.prototype.slice.call(arguments);
          var rawUri = __safe(function () { return args[0] ? args[0].toString() : ''; }) || '';
          var safeUri = __clip(__stripQuery(rawUri), 120);
          var payload = {
            event: 'provider_write',
            cls: 'android.content.ContentResolver',
            method: methodName,
            uri: safeUri,
            uri_len: rawUri.length,
            scheme: _schemeOf(rawUri),
            key_count: 0,
            sensitive_keys: SENSITIVE.test(safeUri),
          };
          for (var j = 1; j < args.length; j++) {
            var arg = args[j];
            if (methodName === 'openFileDescriptor' && typeof arg === 'string') {
              payload.mode = __clip(arg, 16);
            } else if (arg && typeof arg !== 'string' && typeof arg !== 'number') {
              var clsName = __safe(function () {
                return arg.$className || (arg.getClass ? arg.getClass().getName() : '');
              }) || '';
              if (clsName === 'android.content.ContentValues') {
                var info = _scanContentValues(arg);
                payload.key_count = info.key_count;
                payload.sensitive_keys = payload.sensitive_keys || info.sensitive_keys;
              }
            }
          }
          __send('provider_file', payload);
          return ov.apply(self, arguments);
        };
      })(ovs[i]);
    }
  }

  __install('android.content.ContentResolver', 240, function (CR) {
    var methods = ['insert', 'update', 'delete', 'bulkInsert', 'openOutputStream', 'openFileDescriptor'];
    for (var i = 0; i < methods.length; i++) {
      _hookResolverWrite(CR, methods[i]);
    }
  });

  __install('android.content.ContextWrapper', 240, function (CW) {
    if (!CW.openFileOutput || !CW.openFileOutput.overloads) return;
    var ovs = CW.openFileOutput.overloads;
    for (var i = 0; i < ovs.length; i++) {
      (function (ov) {
        ov.implementation = function (name, mode) {
          var self = this;
          var fname = __clip(name === null || name === undefined ? '' : String(name), 80);
          var m = typeof mode === 'number' ? mode : 0;
          __send('provider_file', {
            event: 'open_file_output',
            cls: 'android.content.ContextWrapper',
            method: 'openFileOutput',
            name: fname,
            mode: m,
            world_readable: (m & 1) !== 0,
            world_writable: (m & 2) !== 0,
            append_mode: (m & 32768) !== 0,
            sensitive_hint: SENSITIVE.test(fname),
          });
          return ov.apply(self, arguments);
        };
      })(ovs[i]);
    }
  });
});
