/* Native shared-library dynamic loading provenance (System/Runtime load and loadLibrary).
 * Flags loads pointing at world-writable or app-writable runtime directories.
 */
__register(function () {
  function _isWritableLoadPath(p) {
    var s = String(p || '');
    return /^\/(?:data\/local\/tmp|sdcard|storage\/emulated|mnt\/|tmp|data\/(?:data|user\/\d+)\/[^/]+\/(?:files|cache|code_cache|app_[^/]+))\b/i.test(s);
  }

  function _hookLoadOverloads(cls, clsName, methodName, op) {
    if (!cls[methodName] || !cls[methodName].overloads) return;
    var ovs = cls[methodName].overloads;
    for (var i = 0; i < ovs.length; i++) {
      (function (ov) {
        ov.implementation = function () {
          var self = this;
          var args = Array.prototype.slice.call(arguments);
          var targetArg = '';
          for (var k = 0; k < args.length; k++) {
            if (typeof args[k] === 'string') {
              targetArg = args[k];
              break;
            }
          }
          var payload = {
            event: 'native_library_load',
            cls: clsName,
            method: methodName,
            op: op,
            writable_path: op === 'load' ? _isWritableLoadPath(targetArg) : false,
          };
          if (op === 'load') {
            payload.lib_path = __clip(targetArg, 160);
          } else {
            payload.lib_name = __clip(targetArg, 80);
          }
          __send('native_load', payload);
          return ov.apply(self, arguments);
        };
      })(ovs[i]);
    }
  }

  __install('java.lang.System', 240, function (Sys) {
    _hookLoadOverloads(Sys, 'java.lang.System', 'loadLibrary', 'loadLibrary');
    _hookLoadOverloads(Sys, 'java.lang.System', 'load', 'load');
  });

  __install('java.lang.Runtime', 240, function (RT) {
    _hookLoadOverloads(RT, 'java.lang.Runtime', 'loadLibrary', 'loadLibrary');
    _hookLoadOverloads(RT, 'java.lang.Runtime', 'loadLibrary0', 'loadLibrary');
    _hookLoadOverloads(RT, 'java.lang.Runtime', 'load', 'load');
    _hookLoadOverloads(RT, 'java.lang.Runtime', 'load0', 'load');
  });
});
