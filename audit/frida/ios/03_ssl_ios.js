/* 03_ssl_ios.js - SecTrustEvaluate / URLSession server trust observation + --unpin aid. */
__register(function () {
  var secEval = (typeof Module !== 'undefined' && Module.findExportByName)
    ? Module.findExportByName('Security', 'SecTrustEvaluateWithError')
    : null;
  if (secEval) {
    Interceptor.attach(secEval, {
      onEnter: function (args) {
        this._errPtr = args[1];
      },
      onLeave: function (retval) {
        var opts = __opts() || {};
        if (opts.unpin) {
          var errPtr = this._errPtr;
          if (errPtr && !(errPtr.isNull && errPtr.isNull()) && Memory && Memory.writePointer) {
            __safe(function () { Memory.writePointer(errPtr, ptr(0)); });
          }
          retval.replace(ptr(1));
          __send('ios_ssl', { event: 'SecTrustEvaluateWithError.unpin', trusted: true, outcome: 'bypassed' });
          return;
        }
        var ok = Boolean(retval && retval.toInt32 && retval.toInt32() !== 0);
        __send('ios_ssl', {
          event: 'SecTrustEvaluateWithError',
          trusted: ok,
          outcome: ok ? 'accepted' : 'rejected'
        });
      }
    });
  }

  var secLegacy = (typeof Module !== 'undefined' && Module.findExportByName)
    ? Module.findExportByName('Security', 'SecTrustEvaluate')
    : null;
  if (secLegacy) {
    Interceptor.attach(secLegacy, {
      onEnter: function (args) {
        this._resPtr = args[1];
      },
      onLeave: function (retval) {
        var opts = __opts() || {};
        if (opts.unpin) {
          var resPtr = this._resPtr;
          if (resPtr && !(resPtr.isNull && resPtr.isNull()) && Memory && Memory.writeU32) {
            __safe(function () { Memory.writeU32(resPtr, 4); });
          }
          retval.replace(ptr(0));
          __send('ios_ssl', { event: 'SecTrustEvaluate.unpin', trusted: true, outcome: 'bypassed' });
          return;
        }
        var resPtr = this._resPtr;
        var resVal = __safe(function () { return Memory.readU32(resPtr); });
        __send('ios_ssl', {
          event: 'SecTrustEvaluate',
          trusted: resVal === 1 || resVal === 4,
          outcome: (resVal === 1 || resVal === 4) ? 'accepted' : 'rejected'
        });
      }
    });
  }
});
