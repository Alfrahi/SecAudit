/* 04_auth_ios.js - LocalAuthentication LAContext biometric evaluation hook. */
__register(function () {
  __install('LAContext', function (Cls) {
    var m = Cls['- evaluatePolicy:localizedReason:reply:'];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter: function (args) {
        var policy = __safe(function () { return args[2].toInt32(); });
        var reason = __safe(function () { return new ObjC.Object(args[3]).toString(); }) || '';
        __send('ios_auth', {
          event: 'LAContext.evaluatePolicy',
          policy: policy,
          reason_len: reason.length
        });
      }
    });
  }, true);
});
