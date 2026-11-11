/* 05_root.js - root/emulator-detection inventory (detection, not evasion). */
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
  try {
    var PB = Java.use('java.lang.ProcessBuilder');
    PB.start.implementation = function () {
      __send('root', {
        event: 'ProcessBuilder.start',
        cmd: __clip(__safe(function () { return this.command().toString(); }, ''), 120)
      });
      return this.start();
    };
  } catch (e) {}

  try {
    var RT = Java.use('java.lang.Runtime');
    RT.exec.overload('java.lang.String').implementation = function (cmd) {
      __send('root', { event: 'Runtime.exec', cmd: __clip(cmd, 120) });
      return this.exec(cmd);
    };
    RT.exec.overload('[Ljava.lang.String;').implementation = function (argv) {
      __send('root', { event: 'Runtime.exec[]',
        cmd: __clip(__safe(function () { return String(argv.join(' ')); }, ''), 120) });
      return this.exec(argv);
    };
  } catch (e) {}
});
