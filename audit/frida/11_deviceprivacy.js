/* 11_deviceprivacy.js - device identifiers, SMS and location access.
 *
 * Complements the static PRIV-DEVICE-ID / PRIV-SMS / PRIV-LOCATION rules
 * with runtime evidence.  Observation only: identifiers, message bodies and
 * coordinates are never reported - method names, flags and lengths only
 * (same policy as 10_privacy.js and 08_logs.js).
 *
 * Same java-bridge realities as 10_privacy.js: _util.__safe(fn) calls fn()
 * with no receiver, so every callback here reads only `arguments` (never
 * `this`), and these classes load after the installer runs, so every hook
 * goes through the retrying install(name, attempts, apply) and reports
 * hook_unavailable instead of failing silently.
 */
__register(function () {
  // _util.__safe(fn) ignores a second argument and returns null on failure;
  // this form honours a default value.
  function __deft(fn, dflt) {
    var v = __safe(fn);
    return (v === null || v === undefined) ? dflt : v;
  }

  function install(name, attempts, apply) {
    var cls = __safe(function () { return Java.use(name); });
    if (cls) {
      try {
        apply(cls);
      } catch (e) {
        __send('_util', { event: 'installer_error', cls: name, msg: String(e) });
      }
      return;
    }
    if (attempts <= 0) {
      __send('_util', { event: 'hook_unavailable', cls: name });
      return;
    }
    setTimeout(function () {
      __perf(function () { install(name, attempts - 1, apply); });
    }, 50);
  }

  // Hook every overload of each named method.  The original is invoked via
  // the captured overload object (ov.apply), never via this[m](), which
  // would recurse into the replacement.  `extra` maps field name -> fn(args).
  function hookAll(cls, methods, event, extra) {
    methods.forEach(function (m) {
      try {
        var fn = cls[m];
        if (!fn || !fn.overloads) return;
        fn.overloads.forEach(function (ov) {
          ov.implementation = function () {
            var data = { event: event, method: m };
            if (extra) {
              for (var k in extra) {
                try { data[k] = extra[k](arguments); } catch (e) {}
              }
            }
            __send('deviceprivacy', data);
            return ov.apply(this, arguments);
          };
        });
      } catch (e) {}
    });
  }

  // ---------------- persistent device identifiers ---------------------------
  // Method name only; the identifier value is never read.
  install('android.telephony.TelephonyManager', 240, function (TM) {
    hookAll(TM, ['getDeviceId', 'getImei', 'getMeid', 'getLine1Number',
                 'getSubscriberId', 'getSimSerialNumber'], 'device_id_read');
  });

  // ---------------- SMS ------------------------------------------------------
  // The destination address is reported as a length only; the message body
  // (arguments[1] and beyond for text messages) is never read.
  install('android.telephony.SmsManager', 240, function (SM) {
    hookAll(SM, ['sendTextMessage', 'sendMultipartTextMessage', 'sendDataMessage'],
            'sms_send', {
              dest_len: function (args) {
                return __deft(function () {
                  // a null destination must not report the length of "null"
                  return (args[0] === null || args[0] === undefined) ? -1 : String(args[0]).length;
                }, -1);
              }
            });
  });

  // ---------------- location -------------------------------------------------
  // The provider name is not sensitive; the coordinates returned are never
  // reported (the hook observes the request, not the fix).
  install('android.location.LocationManager', 240, function (LM) {
    hookAll(LM, ['requestLocationUpdates', 'requestSingleUpdate', 'getLastKnownLocation'],
            'location_request', {
              provider: function (args) {
                for (var i = 0; i < args.length; i++) {
                  if (typeof args[i] === 'string') return __clip(args[i], 30);
                }
                return '';
              }
            });
  });
});
