/* 08_logs.js - logcat leakage observation (values masked by key-name).
 *
 * android.util.Log is a framework class loaded with the app process, so the
 * retrying __install() from _util.js resolves on its first
 * attempt; going through it uniformly means a future class that is NOT
 * already loaded still gets a coverage gap instead of silence.
 */
__register(function () {
  var LEVELS = { v: 'VERBOSE', d: 'DEBUG', i: 'INFO', w: 'WARN', e: 'ERROR', wtf: 'ASSERT' };

  ['d', 'e', 'i', 'w', 'v', 'wtf'].forEach(function (lvl) {
    __install('android.util.Log', 240, function (L) {
      var key = 'android.util.Log.' + lvl;
      var fn = L[lvl];
      if (!fn) return;
      L[lvl].overload('java.lang.String', 'java.lang.String').implementation =
        function (tag, msg) {
          __send('logs', {
            event: 'Log.' + lvl,
            level: LEVELS[lvl],
            tag: __clip(tag, 40),
            len: __safe(function () { return String(msg).length; }, 0),
            contains_sensitive: SENSITIVE.test(String(tag) + '|' + String(msg))
              // report the flag, never the value
          });
          return fn.call(this, tag, msg);
        };
    });
  });
});
