/* 02_storage.js - local storage observation (no secret values are logged).
 *
 * Storage classes are loaded when the app first touches them, which can be
 * after our installer runs, so each hook goes through the retrying
 * __install() from _util.js. Optional library hooks pass optional=true
 * and stay silent when absent.
 */
__register(function () {
  function _isExternalPath(p) {
    return /\/sdcard(?:\/|$)|\/storage\/(?:emulated|self|extSdCard|sdcard\d+|usbdisk|[0-9a-f]{4}-[0-9a-f]{4})(?:\/|$)|\/mnt\/(?:sdcard|media_rw)(?:\/|$)/i.test(String(p || ''));
  }

  function _hookPrefPut(SP, methodName, valueType) {
    if (!SP || !SP[methodName]) return;
    function _installImpl(target, ov) {
      target.implementation = function (k, v) {
        var payload = {
          event: 'SharedPreferences.' + methodName,
          cls: 'android.app.SharedPreferencesImpl$EditorImpl',
          method: methodName,
          key: k,
          sensitive: SENSITIVE.test(String(k)),
          value_type: valueType
        };
        if (valueType === 'string') {
          var vlen = __safe(function () { return v === null || v === undefined ? 0 : String(v).length; });
          payload.value_len = typeof vlen === 'number' ? vlen : 0;
        } else if (valueType === 'stringSet') {
          var vcnt = __safe(function () {
            if (!v) return 0;
            if (typeof v.size === 'function') return v.size();
            if (typeof v.length === 'number') return v.length;
            return 0;
          });
          payload.value_count = typeof vcnt === 'number' ? vcnt : 0;
        }
        __send('storage', payload);
        return ov ? ov.apply(this, arguments) : this[methodName](k, v);
      };
    }
    try {
      var m = SP[methodName];
      if (m.overloads && m.overloads.length) {
        for (var i = 0; i < m.overloads.length; i++) {
          _installImpl(m.overloads[i], m.overloads[i]);
        }
      } else {
        _installImpl(m, null);
      }
    } catch (e) {}
  }

  __install('android.app.SharedPreferencesImpl$EditorImpl', 240, function (SP) {
    _hookPrefPut(SP, 'putString', 'string');
    _hookPrefPut(SP, 'putInt', 'int');
    _hookPrefPut(SP, 'putBoolean', 'boolean');
    _hookPrefPut(SP, 'putLong', 'long');
    _hookPrefPut(SP, 'putFloat', 'float');
    _hookPrefPut(SP, 'putStringSet', 'stringSet');
  });

  __install('androidx.datastore.preferences.core.MutablePreferences', 240, function (MP) {
    if (MP.set) {
      function _installSet(target, ov) {
        target.implementation = function (key, value) {
          var keyName = __safe(function () {
            return key && key.getName ? String(key.getName()) : '';
          }) || '';
          var valType = __safe(function () {
            if (value === null || value === undefined) return 'null';
            if (typeof value !== 'object') return typeof value;
            return value.$className ? String(value.$className) : (value.getClass ? String(value.getClass().getName()) : 'object');
          }) || 'unknown';
          var payload = {
            event: 'DataStore.set',
            cls: 'androidx.datastore.preferences.core.MutablePreferences',
            method: 'set',
            key: keyName,
            sensitive: SENSITIVE.test(keyName),
            value_type: valType
          };
          if (typeof value === 'string' || valType === 'java.lang.String') {
            var slen = __safe(function () { return String(value).length; });
            payload.value_len = typeof slen === 'number' ? slen : 0;
          }
          __send('storage', payload);
          return ov ? ov.apply(this, arguments) : this.set(key, value);
        };
      }
      try {
        if (MP.set.overloads && MP.set.overloads.length) {
          for (var i = 0; i < MP.set.overloads.length; i++) {
            _installSet(MP.set.overloads[i], MP.set.overloads[i]);
          }
        } else {
          _installSet(MP.set, null);
        }
      } catch (e1) {}
    }
    if (MP.putAll) {
      function _installPutAll(target, ov) {
        target.implementation = function (pairs) {
          var meta = __safe(function () {
            var cnt = 0;
            var firstKey = '';
            var sensKey = '';
            if (pairs && typeof pairs.length === 'number') {
              cnt = pairs.length;
              for (var j = 0; j < pairs.length; j++) {
                var p = pairs[j];
                var kn = (p && p.getKey && p.getKey() && p.getKey().getName) ? String(p.getKey().getName()) : '';
                if (!firstKey && kn) firstKey = kn;
                if (kn && SENSITIVE.test(kn) && !sensKey) sensKey = kn;
              }
            }
            return { count: cnt, key: sensKey || firstKey, sensitive: !!sensKey };
          }) || { count: 0, key: '', sensitive: false };
          __send('storage', {
            event: 'DataStore.putAll',
            cls: 'androidx.datastore.preferences.core.MutablePreferences',
            method: 'putAll',
            key: meta.key,
            keys_count: meta.count,
            sensitive: meta.sensitive
          });
          return ov ? ov.apply(this, arguments) : this.putAll(pairs);
        };
      }
      try {
        if (MP.putAll.overloads && MP.putAll.overloads.length) {
          for (var k = 0; k < MP.putAll.overloads.length; k++) {
            _installPutAll(MP.putAll.overloads[k], MP.putAll.overloads[k]);
          }
        } else {
          _installPutAll(MP.putAll, null);
        }
      } catch (e2) {}
    }
  }, true);

  function _hookDataStoreUpdate(clsName) {
    __install(clsName, 240, function (DS) {
      if (!DS.updateData || !DS.updateData.overloads) return;
      for (var i = 0; i < DS.updateData.overloads.length; i++) {
        (function (ov) {
          ov.implementation = function () {
            __send('storage', {
              event: 'DataStore.updateData',
              cls: clsName,
              method: 'updateData',
              sensitive: false
            });
            return ov.apply(this, arguments);
          };
        })(DS.updateData.overloads[i]);
      }
    }, true);
  }
  _hookDataStoreUpdate('androidx.datastore.core.DataStoreImpl');
  _hookDataStoreUpdate('androidx.datastore.core.SingleProcessDataStore');

  __install('java.io.FileOutputStream', 240, function (FOS) {
    try {
      var fosStr = FOS.$init.overload('java.lang.String');
      fosStr.implementation = function (path) {
        __send('storage', {
          event: 'FileOutputStream',
          cls: 'java.io.FileOutputStream',
          method: '$init',
          path: path,
          in_external: _isExternalPath(path)
        });
        return fosStr.apply(this, arguments);
      };
    } catch (e1) {}
    try {
      var fosStrBool = FOS.$init.overload('java.lang.String', 'boolean');
      fosStrBool.implementation = function (path, append) {
        __send('storage', {
          event: 'FileOutputStream',
          cls: 'java.io.FileOutputStream',
          method: '$init',
          path: path,
          append: !!append,
          in_external: _isExternalPath(path)
        });
        return fosStrBool.apply(this, arguments);
      };
    } catch (e2) {}
    try {
      var fosFile = FOS.$init.overload('java.io.File');
      fosFile.implementation = function (f) {
        var path = __safe(function () { return f ? f.getAbsolutePath() : ''; }) || '';
        __send('storage', {
          event: 'FileOutputStream(File)',
          cls: 'java.io.FileOutputStream',
          method: '$init',
          path: path,
          in_external: _isExternalPath(path)
        });
        return fosFile.apply(this, arguments);
      };
    } catch (e3) {}
    try {
      var fosFileBool = FOS.$init.overload('java.io.File', 'boolean');
      fosFileBool.implementation = function (f, b) {
        var path = __safe(function () { return f ? f.getAbsolutePath() : ''; }) || '';
        __send('storage', {
          event: 'FileOutputStream(File)',
          cls: 'java.io.FileOutputStream',
          method: '$init',
          path: path,
          append: !!b,
          in_external: _isExternalPath(path)
        });
        return fosFileBool.apply(this, arguments);
      };
    } catch (e4) {}
  });

  __install('com.tencent.mmkv.MMKV', 240, function (DB) {
    DB.putString.implementation = function (k, v) {
      var vlen = __safe(function () { return v === null || v === undefined ? 0 : String(v).length; });
      __send('storage', { event: 'MMKV.putString', key: k,
        sensitive: SENSITIVE.test(String(k)),
        value_len: typeof vlen === 'number' ? vlen : 0 });
      return this.putString(k, v);
    };
  }, true);
});
