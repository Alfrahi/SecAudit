/* 04_auth_ios.js - LocalAuthentication LAContext biometric evaluation hooks.
 *
 * Captures the invoked policy and, when the reply block can be wrapped, the
 * asynchronous outcome (success/failure/cancel/passcode fallback) derived from
 * the reply's LAError code. Never emits the localized reason text.
 */
__register(function () {
  var LA_POLICY_NAMES = {
    1: 'LAPolicyDeviceOwnerAuthenticationWithBiometrics',
    2: 'LAPolicyDeviceOwnerAuthentication'
  };

  // LAErrorDomain codes (LAError.h) mapped to outcome labels.
  var LA_ERROR_OUTCOMES = {
    1: 'failed',
    2: 'user_cancel',
    3: 'user_fallback',
    4: 'system_cancel',
    5: 'passcode_not_set',
    6: 'biometry_not_available',
    7: 'biometry_not_enrolled',
    8: 'biometry_lockout',
    9: 'app_cancel',
    10: 'invalid_context',
    11: 'not_interactive'
  };

  function _policyName(policy) {
    var n = Number(policy);
    return LA_POLICY_NAMES[n] || ('raw:' + policy);
  }

  var _wrappedReplyKeys = {};

  function _addrKey(p) {
    if (!p) return '';
    var s = __safe(function () { return p.toString(); });
    if (s && s !== '[object Object]') return s;
    if (p._v !== undefined) return 'v:' + String(p._v);
    return '';
  }

  // The reply's BOOL arrives as a primitive or a boxed pointer depending on
  // how the bridge marshals the block signature.
  function _replySuccess(v) {
    if (v === true) return true;
    if (v === false || v === null || v === undefined) return false;
    if (typeof v === 'number') return v !== 0;
    if (v.toInt32) return v.toInt32() !== 0;
    return Boolean(v);
  }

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
          policy_name: _policyName(policy),
          reason_len: reason.length
        });
        // The reply block fires later with (BOOL success, NSError *error);
        // wrapping it records the asynchronous verdict instead of leaving the
        // invocation as the only evidence.
        var replyPtr = args[4];
        if (!replyPtr || (replyPtr.isNull && replyPtr.isNull())) return;
        if (typeof ObjC === 'undefined' || typeof ObjC.Block !== 'function') return;
        __safe(function () {
          // A reused reply block pointer yields a fresh JS wrapper per call,
          // so the wrap must be keyed on the pointer itself to stay single.
          var blkKey = _addrKey(replyPtr);
          if (blkKey && _wrappedReplyKeys[blkKey]) return;
          var blk = new ObjC.Block(replyPtr);
          var orig = blk.implementation;
          if (!orig || blk.__secAuditWrapped) return;
          if (blkKey) _wrappedReplyKeys[blkKey] = true;
          blk.__secAuditWrapped = true;
          blk.implementation = function (success, error) {
            var ok = _replySuccess(success);
            var outcome = ok ? 'success' : 'unknown_error';
            var errCode = null;
            __safe(function () {
              if (!error || (error.isNull && error.isNull())) return;
              var err = new ObjC.Object(error);
              var c = (err.code !== undefined && err.code !== null) ? err.code() : null;
              if (c === null || c === undefined) return;
              errCode = c;
              if (!ok) outcome = LA_ERROR_OUTCOMES[c] || 'unknown_error';
            });
            __send('ios_auth', {
              event: 'LAContext.evaluatePolicy.reply',
              policy: policy,
              policy_name: _policyName(policy),
              success: ok,
              outcome: outcome,
              error_code: errCode
            });
            return orig(success, error);
          };
        });
      }
    });
  }, true);
});
