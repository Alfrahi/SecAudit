/* 02_storage.js - local storage observation (no secret values are logged).
 *
 * Storage classes are loaded when the app first touches them, which can be
 * after our installer runs, so each hook goes through the retrying
 * __install() from _util.js. Optional library hooks pass optional=true
 * and stay silent when absent.
 */
__register(function () {
  __install('android.app.SharedPreferencesImpl$EditorImpl', 240, function (SP) {
    SP.putString.implementation = function (k, v) {
      __send('storage', {
        event: 'SharedPreferences.putString',
        key: k,
        sensitive: SENSITIVE.test(String(k)),
        value_len: __safe(function () { return String(v).length; }, 0)
      });
      return this.putString(k, v);
    };
  });

  __install('java.io.FileOutputStream', 240, function (FOS) {
    FOS.$init.overload('java.lang.String').implementation = function (path) {
      __send('storage', {
        event: 'FileOutputStream',
        path: path,
        in_external: /\/sdcard\/|\/storage\/emulated\//.test(String(path))
      });
      return this.$init(path);
    };
  });

  __install('java.io.FileOutputStream', 240, function (FOS3) {
    FOS3.$init.overload('java.io.File', 'boolean').implementation = function (f, b) {
      __send('storage', {
        event: 'FileOutputStream(File)',
        path: __safe(function () { return f.getAbsolutePath(); }, ''),
        append: b
      });
      return this.$init(f, b);
    };
  });

  __install('com.tencent.mmkv.MMKV', 240, function (DB) {
    DB.putString.implementation = function (k, v) {
      __send('storage', { event: 'MMKV.putString', key: k,
        sensitive: SENSITIVE.test(String(k)),
        value_len: __safe(function () { return String(v).length; }, 0) });
      return this.putString(k, v);
    };
  }, true);
});
