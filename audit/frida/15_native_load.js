/* Native shared-library dynamic loading provenance (System/Runtime load and loadLibrary).
 * Flags loads pointing at world-writable or app-writable runtime directories.
 */
__register(function () {
  var _threadCls = null;
  var _activeLoadDepth = {};

  __install('java.lang.Thread', 2, function (T) {
    _threadCls = T;
  }, true);

  function _tid() {
    if (typeof Process !== 'undefined' && Process.getCurrentThreadId) {
      try { return String(Process.getCurrentThreadId()); } catch (e) {}
    }
    return __safe(function () {
      return _threadCls && _threadCls.currentThread
        ? String(_threadCls.currentThread().getId())
        : null;
    }) || 'default';
  }

  function _isWritableLoadPath(p) {
    var s = String(p || '');
    return /^\/(?:data\/local\/tmp|sdcard|storage\/emulated|mnt\/|tmp|data\/(?:data|user\/\d+)\/[^/]+\/(?:files|cache|code_cache|app_[^/]+))\b/i.test(s);
  }

  function _hookLoadOverloads(cls, clsName, methodName, op) {
    if (!cls[methodName] || !cls[methodName].overloads) return;
    var ovs = cls[methodName].overloads;
    var isInternalDelegation = (
      clsName === 'java.lang.Runtime' &&
      /^(loadLibrary0|load0|loadLibrary|load)$/.test(methodName)
    );
    for (var i = 0; i < ovs.length; i++) {
      (function (ov) {
        ov.implementation = function () {
          var self = this;
          var args = Array.prototype.slice.call(arguments);
          var depthKey = _tid() + ':' + op;
          var depth = _activeLoadDepth[depthKey] || 0;
          // System.load* may delegate through Runtime.load* and Runtime.load*0 on the
          // same thread; suppress internal Runtime hops when already inside an outer load.
          if (isInternalDelegation && depth > 0) {
            return ov.apply(self, arguments);
          }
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
          _activeLoadDepth[depthKey] = depth + 1;
          try {
            return ov.apply(self, arguments);
          } finally {
            var remaining = (_activeLoadDepth[depthKey] || 1) - 1;
            if (remaining > 0) {
              _activeLoadDepth[depthKey] = remaining;
            } else {
              delete _activeLoadDepth[depthKey];
            }
          }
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
