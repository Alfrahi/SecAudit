/* Native shared-library dynamic loading provenance (Runtime load0/loadLibrary0).
 * Flags loads pointing at world-writable or app-writable runtime directories.
 *
 * CALLER-SENSITIVITY CONTRACT — hook only Runtime.load0/loadLibrary0:
 * System.load/loadLibrary and Runtime's public load/loadLibrary wrappers are
 * caller-sensitive on ART: they resolve the linker namespace through
 * VMStack.getStackClass1(), i.e. the class of the IMMEDIATE caller.  A Frida
 * implementation replacement inserts a proxy frame between the app and the
 * original method, so the caller class becomes the Frida proxy and the load
 * resolves against the wrong classloader namespace.  This broke WebView
 * creation outright on Trichrome images (dlopen failed: library
 * "libmonochrome_64.so" not found -> ProcessInitException -> app crash), and
 * any app loading split-APK native libraries through its own classloader
 * would fail the same way.  load0/loadLibrary0 take fromClass as an explicit
 * argument, so replacing them preserves namespace resolution; every Java
 * library load (System.load*, Runtime.load*, and direct Runtime wrappers)
 * funnels through these two.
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
          var args = Array.prototype.slice.call(arguments);
          // args[0] is fromClass (explicit on load0/loadLibrary0) — pass the
          // caller's own value through untouched so the classloader namespace
          // of the ORIGINAL caller is preserved (see the header contract).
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
          return ov.apply(this, arguments);
        };
      })(ovs[i]);
    }
  }

  __install('java.lang.Runtime', 240, function (RT) {
    _hookLoadOverloads(RT, 'java.lang.Runtime', 'loadLibrary0', 'loadLibrary');
    _hookLoadOverloads(RT, 'java.lang.Runtime', 'load0', 'load');
  });
});
