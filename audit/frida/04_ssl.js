/* 04_ssl.js - TLS trust-decision observation + neutralisation aid.
 *
 * Two parts:
 *   1. passive observation of trust decisions (reports what the app accepts),
 *   2. an OPTIONAL unpinning mode used only to observe traffic that would
 *      otherwise be unreadable.  Controlled by __UNPIN env flag from the
 *      driver (default false).
 *
 * IMPORTANT: observations are emitted *after* the real platform method runs.
 * A baseline trust check that throws must not be reported as "accepted".
 */
__register(function () {
  try {
    var X509TM = Java.use('javax.net.ssl.X509TrustManager');
    X509TM.checkServerTrusted.implementation = function (chain, auth) {
      var info = {
        event: 'checkServerTrusted',
        chain_len: __safe(function () { return chain.length; }, 0),
        subject: __clip(__safe(function () {
          return chain.length > 0 ? chain[0].getSubjectDN().getName() : '';
        }, ''), 120),
        trust_manager: __clip(__safe(function () { return String(this.$className); }, ''), 160)
      };
      try {
        var result = this.checkServerTrusted(chain, auth);
        info.outcome = 'accepted';
        __send('ssl', info);
        return result;
      } catch (e) {
        info.outcome = 'rejected';
        info.error = __clip(__safe(function () { return String(e); }, ''), 160);
        __send('ssl', info);
        throw e;
      }
    };
  } catch (e) {}

  try {
    var HV = Java.use('javax.net.ssl.HostnameVerifier');
    HV.verify.overload('java.lang.String', 'javax.net.ssl.SSLSession').implementation
      = function (host, session) {
        var info = {
          event: 'HostnameVerifier.verify',
          host: host,
          peer_host: __clip(__safe(function () { return String(session.getPeerHost()); }, ''), 160)
        };
        try {
          var r = this.verify(host, session);
          info.verdict = !!r;
          info.outcome = r ? 'accepted' : 'rejected';
          __send('ssl', info);
          return r;
        } catch (e) {
          info.verdict = false;
          info.outcome = 'rejected';
          info.error = __clip(__safe(function () { return String(e); }, ''), 160);
          __send('ssl', info);
          throw e;
        }
      };
  } catch (e) {}

  try {
    var WVC = Java.use('android.webkit.WebViewClient');
    WVC.onReceivedSslError.implementation = function (view, handler, error) {
      __send('ssl', {
        event: 'WebViewClient.onReceivedSslError',
        error: __clip(__safe(function () { return String(error.toString()); }, ''), 120),
        handler: __clip(__safe(function () { return String(handler.getClass().getName()); }, ''), 160)
        // The decision is recorded on SslErrorHandler.proceed/cancel below;
      });
      return this.onReceivedSslError(view, handler, error);
    };
  } catch (e) {}

  // The only reliable signal that a WebView accepted an invalid certificate
  // is an explicit call to SslErrorHandler.proceed().
  try {
    var SEH = Java.use('android.webkit.SslErrorHandler');
    SEH.proceed.implementation = function () {
      __send('ssl', { event: 'SslErrorHandler.proceed' });
      return this.proceed();
    };
    SEH.cancel.implementation = function () {
      __send('ssl', { event: 'SslErrorHandler.cancel' });
      return this.cancel();
    };
  } catch (e) {}

  try {
    var SH = Java.use('javax.net.ssl.HttpsURLConnection');
    SH.setDefaultSSLSocketFactory.implementation = function (f) {
      __send('ssl', { event: 'setDefaultSSLSocketFactory', factory: f ? f.getClass().getName() : '' });
      return this.setDefaultSSLSocketFactory(f);
    };
  } catch (e) {}

  try {
    var Pix = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    Pix.verifyChain.implementation = function (ucerts, authType, ocspData) {
      __send('ssl', { event: 'Conscrypt.TrustManagerImpl.verifyChain',
        authType: authType,
        chain_len: __safe(function () { return ucerts.length; }, 0) });
      return this.verifyChain(ucerts, authType, ocspData);
    };
  } catch (e) {}
});
