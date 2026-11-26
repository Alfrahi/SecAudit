/* Analytics and advertising SDK runtime presence inventory.
 * Uses optional installs so absent SDKs never trigger hook_unavailable.
 * Reports SDK/class/method identifiers only — never API keys, tokens, or event parameters.
 */
__register(function () {
  var SDK_PROBES = [
    ['FirebaseAnalytics', 'com.google.firebase.analytics.FirebaseAnalytics', ['getInstance', 'logEvent']],
    ['AdMob', 'com.google.android.gms.ads.MobileAds', ['initialize']],
    ['AppsFlyer', 'com.appsflyer.AppsFlyerLib', ['init', 'start']],
    ['Adjust', 'com.adjust.sdk.Adjust', ['onCreate', 'trackEvent']],
    ['Mixpanel', 'com.mixpanel.android.mpmetrics.MixpanelAPI', ['getInstance', 'track']],
    ['FacebookAppEvents', 'com.facebook.appevents.AppEventsLogger', ['newLogger', 'logEvent']],
    ['Amplitude', 'com.amplitude.api.Amplitude', ['getInstance', 'initialize']],
  ];

  var seen = {};

  function _emitSdk(sdk, clsName, methodName) {
    var key = sdk + ':' + methodName;
    if (seen[key]) return;
    seen[key] = true;
    __send('analytics', {
      event: 'sdk_detected',
      sdk: sdk,
      cls: clsName,
      method: sdk + '.' + methodName,
    });
  }

  for (var i = 0; i < SDK_PROBES.length; i++) {
    (function (spec) {
      var sdk = spec[0];
      var clsName = spec[1];
      var methods = spec[2];
      __install(clsName, 10, function (Cls) {
        _emitSdk(sdk, clsName, 'class_loaded');
        for (var j = 0; j < methods.length; j++) {
          var m = methods[j];
          if (!Cls[m] || !Cls[m].overloads) continue;
          for (var k = 0; k < Cls[m].overloads.length; k++) {
            (function (ov, methodName) {
              ov.implementation = function () {
                var self = this;
                _emitSdk(sdk, clsName, methodName);
                return ov.apply(self, arguments);
              };
            })(Cls[m].overloads[k], m);
          }
        }
      }, true);
    })(SDK_PROBES[i]);
  }
});
