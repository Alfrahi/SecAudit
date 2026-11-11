/* 02_storage.js - local storage observation (no secret values are logged). */
__register(function () {
  try {
    var SP = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
    SP.putString.implementation = function (k, v) {
      __send('storage', {
        event: 'SharedPreferences.putString',
        key: k,
        sensitive: SENSITIVE.test(String(k)),
        value_len: __safe(function () { return String(v).length; }, 0)
      });
      return this.putString(k, v);
    };
  } catch (e) {}

  try {
    var SP2 = Java.use('android.app.SharedPreferences$Editor');
    SP2.putString.implementation = function (k, v) {
      __send('storage', {
        event: 'SharedPreferences.putString(iface)',
        key: k, sensitive: SENSITIVE.test(String(k)),
        value_len: __safe(function () { return String(v).length; }, 0)
      });
      return this.putString(k, v);
    };
  } catch (e) {}

  try {
    var FOS = Java.use('java.io.FileOutputStream');
    FOS.$init.overload('java.lang.String').implementation = function (path) {
      __send('storage', {
        event: 'FileOutputStream',
        path: path,
        in_external: /\/sdcard\/|\/storage\/emulated\//.test(String(path))
      });
      return this.$init(path);
    };
  } catch (e) {}

  try {
    var FOS3 = Java.use('java.io.FileOutputStream');
    FOS3.$init.overload('java.io.File', 'boolean').implementation = function (f, b) {
      __send('storage', {
        event: 'FileOutputStream(File)',
        path: __safe(function () { return f.getAbsolutePath(); }, ''),
        append: b
      });
      return this.$init(f, b);
    };
  } catch (e) {}

  try {
    var DB = Java.use('com.tencent.mmkv.v2.MMKV');
    DB.putString.implementation = function (k, v) {
      __send('storage', { event: 'MMKV.putString', key: k,
        sensitive: SENSITIVE.test(String(k)),
        value_len: __safe(function () { return String(v).length; }, 0) });
      return this.putString(k, v);
    };
  } catch (e) {}
});
