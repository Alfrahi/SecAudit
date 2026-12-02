/* 05_root.js - root/emulator-detection inventory (detection, not evasion).
 *
 * Framework classes (ProcessBuilder, Runtime) go through the retrying
 * __install() from _util.js.  The third-party detector check below runs as
 * a single synchronous pass at bootstrap; detector libraries not yet loaded
 * at bootstrap are not retried to avoid emitting spurious missing-class
 * warnings for libraries absent from the vast majority of apps.
 */
__register(function () {
  var detectors = {
    RootBeer: 'com.scottyab.rootbeer.RootBeer',
    RootBeerNative: 'com.scottyab.rootbeer.RootBeerNative',
    RootUtil: 'eu.chainfire.supersu.RootUtil',
    CheckRoot: 'com.kimchangyoun.rootbeerSample.RootUtil',
    MagiskHide: 'com.topjohnwu.magica.Magica',
    SafetyNet: 'com.google.android.gms.safetynet.SafetyNet',
    SafetyNetClient: 'com.google.android.gms.safetynet.SafetyNetClient',
    PlayIntegrity: 'com.google.android.play.core.integrity.IntegrityManager',
    PlayIntegrityStandard: 'com.google.android.play.integrity.IntegrityManager',
    MagiskDetector: 'com.topjohnwu.magica.Magica'
  };
  for (var name in detectors) {
    try {
      var cls = Java.use(detectors[name]);
      __send('root', { event: 'detector_present', library: name, class: detectors[name] });
      if (name === 'RootBeer') {
        // Observation only: call the real implementation and report what it
        // returned.  Forcing "true" changes app behaviour and can make the
        // target abort before the rest of the hooks fire.
        try {
          cls.isRooted.overload().implementation = function () {
            var r = this.isRooted();
            __send('root', { event: 'RootBeer.isRooted', result: !!r });
            return r;
          };
        } catch (e) {}
        try {
          cls.isRooted.overload('boolean').implementation = function (withRomManager) {
            var r = this.isRooted(withRomManager);
            __send('root', { event: 'RootBeer.isRooted', args: [!!withRomManager], result: !!r });
            return r;
          };
        } catch (e) {}
      }
      if (name === 'RootBeerNative') {
        try {
          cls.checkForMagiskBinary.implementation = function () {
            var r = this.checkForMagiskBinary();
            __send('root', { event: 'RootBeerNative.checkForMagiskBinary', result: !!r });
            return r;
          };
        } catch (e) {}
      }
    } catch (e) { /* class absent - fine */ }
  }

  // ProcessBuilder / su usage is a strong "the app runs something as root" signal
  __install('java.lang.ProcessBuilder', 240, function (PB) {
    PB.start.implementation = function () {
      // __safe() invokes its callback with no receiver (AGENTS.md)
      var self = this;
      __send('root', {
        event: 'ProcessBuilder.start',
        cmd: __clip(__safe(function () { return self.command().toString(); }, ''), 120)
      });
      return this.start();
    };
  });

  var _execThreadCls = null;
  var _activeExecDepth = {};

  __install('java.lang.Thread', 2, function (T) {
    _execThreadCls = T;
  }, true);

  function _execTid() {
    if (typeof Process !== 'undefined' && Process.getCurrentThreadId) {
      try { return String(Process.getCurrentThreadId()); } catch (e) {}
    }
    return __safe(function () {
      return _execThreadCls && _execThreadCls.currentThread
        ? String(_execThreadCls.currentThread().getId())
        : null;
    }) || 'default';
  }

  function _formatCmdArray(argv) {
    return __safe(function () {
      if (!argv) return '';
      if (typeof argv.join === 'function') return String(argv.join(' '));
      var parts = [];
      for (var i = 0; i < argv.length; i++) {
        parts.push(String(argv[i]));
      }
      return parts.join(' ');
    }) || '';
  }

  __install('java.lang.Runtime', 240, function (RT) {
    function hookExec(sig, isArray) {
      try {
        var ov = RT.exec.overload.apply(RT.exec, sig);
        ov.implementation = function () {
          var tid = _execTid();
          var depth = _activeExecDepth[tid] || 0;
          // Runtime.exec overloads delegate internally (String -> String,envp,dir -> String[],envp,dir);
          // emit only for the outermost call on the thread.
          if (depth > 0) {
            return ov.apply(this, arguments);
          }
          var cmdArg = arguments[0];
          var cmdStr = isArray ? _formatCmdArray(cmdArg) : cmdArg;
          __send('root', {
            event: isArray ? 'Runtime.exec[]' : 'Runtime.exec',
            cmd: __clip(cmdStr, 120)
          });
          _activeExecDepth[tid] = depth + 1;
          try {
            return ov.apply(this, arguments);
          } finally {
            var remaining = (_activeExecDepth[tid] || 1) - 1;
            if (remaining > 0) {
              _activeExecDepth[tid] = remaining;
            } else {
              delete _activeExecDepth[tid];
            }
          }
        };
      } catch (e) {
        __send('_util', {
          event: 'installer_error',
          cls: 'java.lang.Runtime',
          method: 'exec',
          sig: sig.join(','),
          msg: String(e)
        });
      }
    }

    // Hook string and array Runtime.exec overloads (including envp and working-dir
    // parameters) without emitting environment arrays that may contain secrets.
    hookExec(['java.lang.String'], false);
    hookExec(['java.lang.String', '[Ljava.lang.String;'], false);
    hookExec(['java.lang.String', '[Ljava.lang.String;', 'java.io.File'], false);
    hookExec(['[Ljava.lang.String;'], true);
    hookExec(['[Ljava.lang.String;', '[Ljava.lang.String;'], true);
    hookExec(['[Ljava.lang.String;', '[Ljava.lang.String;', 'java.io.File'], true);
  });
});
