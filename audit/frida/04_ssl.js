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
 *
 * Every class hook goes through the retrying __install() from _util.js:
 * the classes an app's TLS stack touches appear on first use,
 * which can be after our installer runs, and a class that never loads must
 * surface as hook_unavailable rather than vanish.
 */
__register(function () {
  function hookTrustManager(TM, className) {
    if (!TM || !TM.checkServerTrusted) {
      __send('_util', { event: 'installer_error', cls: className || 'TrustManager', msg: 'checkServerTrusted method not found' });
      return;
    }
    var overloads = TM.checkServerTrusted.overloads;
    for (var i = 0; i < overloads.length; i++) {
      (function (ov) {
        ov.implementation = function () {
          var self = this;
          var chain = arguments[0];
          var info = {
            event: 'checkServerTrusted',
            chain_len: __safe(function () { return chain ? chain.length : 0; }, 0),
            subject: __clip(__safe(function () {
              return chain && chain.length > 0 ? chain[0].getSubjectDN().getName() : '';
            }, ''), 120),
            trust_manager: __clip(__safe(function () {
              return (self && self.$className) ? String(self.$className) : (className || '');
            }, className || ''), 160)
          };
          try {
            var result = ov.apply(this, arguments);
            info.outcome = 'accepted';
            info.verified = true;
            __send('ssl', info);
            return result;
          } catch (e) {
            info.outcome = 'rejected';
            info.verified = false;
            info.error = __clip(__safe(function () { return String(e); }, ''), 160);
            __send('ssl', info);
            throw e;
          }
        };
      })(overloads[i]);
    }
  }

  function hookHostnameVerifier(HV) {
    if (!HV || !HV.verify) {
      __send('_util', { event: 'installer_error', cls: 'HostnameVerifier', msg: 'verify method not found' });
      return;
    }
    var overloads = HV.verify.overloads;
    for (var i = 0; i < overloads.length; i++) {
      (function (ov) {
        ov.implementation = function () {
          var host = arguments[0];
          var session = arguments.length > 1 ? arguments[1] : null;
          var info = {
            event: 'HostnameVerifier.verify',
            host: String(host),
            peer_host: __clip(__safe(function () {
              if (session && session.getPeerHost) return String(session.getPeerHost());
              return '';
            }, ''), 160)
          };
          try {
            var r = ov.apply(this, arguments);
            info.verdict = !!r;
            info.outcome = r ? 'accepted' : 'rejected';
            info.verified = !!r;
            __send('ssl', info);
            return r;
          } catch (e) {
            info.verdict = false;
            info.outcome = 'rejected';
            info.verified = false;
            info.error = __clip(__safe(function () { return String(e); }, ''), 160);
            __send('ssl', info);
            throw e;
          }
        };
      })(overloads[i]);
    }
  }

  __install('javax.net.ssl.X509TrustManager', 240, function (TM) {
    hookTrustManager(TM, null);
  }, true);

  __install('javax.net.ssl.HostnameVerifier', 240, function (HV) {
    hookHostnameVerifier(HV);
  }, true);

  var lastSslAction = 'unknown';

  // The only reliable signal that a WebView accepted an invalid certificate
  // is an explicit call to SslErrorHandler.proceed().
  __install('android.webkit.SslErrorHandler', 240, function (SEH) {
    SEH.proceed.implementation = function () {
      lastSslAction = 'proceed';
      __send('ssl', { event: 'SslErrorHandler.proceed', action: 'proceed' });
      return this.proceed();
    };
    SEH.cancel.implementation = function () {
      lastSslAction = 'cancel';
      __send('ssl', { event: 'SslErrorHandler.cancel', action: 'cancel' });
      return this.cancel();
    };
  });

  __install('android.webkit.WebViewClient', 240, function (WVC) {
    WVC.onReceivedSslError.implementation = function (view, handler, error) {
      var self = this;
      lastSslAction = 'unknown';
      var ret = this.onReceivedSslError(view, handler, error);
      var actionTaken = lastSslAction;
      var clientCls = __clip(__safe(function () {
        return (self && self.$className) ? String(self.$className) : '';
      }, ''), 160) || '';
      __send('ssl', {
        event: 'WebViewClient.onReceivedSslError',
        action: actionTaken,
        cls: clientCls || 'android.webkit.WebViewClient',
        method: 'onReceivedSslError',
        error: __clip(__safe(function () { return String(error.toString()); }, ''), 120),
        handler: __clip(__safe(function () { return String(handler.getClass().getName()); }, ''), 160)
      });
      return ret;
    };
  });

  __install('javax.net.ssl.HttpsURLConnection', 240, function (SH) {
    SH.setDefaultSSLSocketFactory.implementation = function (f) {
      __send('ssl', { event: 'setDefaultSSLSocketFactory', factory: f ? f.getClass().getName() : '' });
      return this.setDefaultSSLSocketFactory(f);
    };
  });

  __install('com.android.org.conscrypt.TrustManagerImpl', 240, function (Pix) {
    if (Pix.verifyChain && Pix.verifyChain.overloads && Pix.verifyChain.overloads.length) {
      var knownSignatures = [
        ['[Ljava.security.cert.X509Certificate;', 'java.lang.String', 'java.lang.String'],
        ['[Ljava.security.cert.X509Certificate;', 'java.lang.String', 'java.lang.String', 'boolean'],
        ['[Ljava.security.cert.X509Certificate;', 'javax.net.ssl.SSLSession', 'java.lang.String', 'boolean']
      ];
      var hookedCount = 0;
      for (var k = 0; k < knownSignatures.length; k++) {
        var sig = knownSignatures[k];
        try {
          var methodOv = Pix.verifyChain.overload.apply(Pix.verifyChain, sig);
          if (methodOv) {
            (function (ov, sigStr) {
              ov.implementation = function () {
                var args = arguments;
                var info = {
                  event: 'Conscrypt.TrustManagerImpl.verifyChain',
                  signature: sigStr,
                  args_count: args.length
                };
                try {
                  var res = ov.apply(this, args);
                  info.verified = true;
                  __send('ssl', info);
                  return res;
                } catch (e) {
                  info.verified = false;
                  info.error = __clip(__safe(function () { return String(e); }, ''), 160);
                  __send('ssl', info);
                  throw e;
                }
              };
            })(methodOv, sig.join(','));
            hookedCount++;
            __send('ssl', { event: 'conscrypt_hooked', signature: sig.join(',') });
          }
        } catch (ignored) {}
      }
      if (hookedCount === 0) {
        Pix.verifyChain.overloads.forEach(function (ov, idx) {
          ov.implementation = function () {
            var args = arguments;
            var info = {
              event: 'Conscrypt.TrustManagerImpl.verifyChain',
              overload_index: idx,
              args_count: args.length
            };
            try {
              var res = ov.apply(this, args);
              info.verified = true;
              __send('ssl', info);
              return res;
            } catch (e) {
              info.verified = false;
              info.error = __clip(__safe(function () { return String(e); }, ''), 160);
              __send('ssl', info);
              throw e;
            }
          };
        });
      }
    }
  }, true);

  __install('okhttp3.CertificatePinner', 240, function (CP) {
    if (CP.check && CP.check.overloads && CP.check.overloads.length) {
      CP.check.overloads.forEach(function (ov) {
        ov.implementation = function (host, peerCerts) {
          var opts = __opts() || {};
          if (opts.unpin) {
            __send('ssl', {
              event: 'unpin_okhttp',
              host: __clip(String(host || ''), 120)
            });
            return;
          }
          try {
            var res = ov.apply(this, arguments);
            var pinsCount = -1;
            try {
              if (this.pins && this.pins.value) {
                pinsCount = this.pins.value.size ? this.pins.value.size() : -1;
              } else if (this.getPins && typeof this.getPins === 'function') {
                pinsCount = this.getPins().size();
              } else if (this.findMatchingPins && typeof this.findMatchingPins === 'function') {
                pinsCount = this.findMatchingPins(host).size();
              }
            } catch (ignored) {}
            if (pinsCount !== 0) {
              __send('ssl', {
                event: 'pinning_active',
                host: __clip(String(host || ''), 120),
                pins_count: pinsCount
              });
            }
            return res;
          } catch (e) {
            throw e;
          }
        };
      });
    }
  }, true);
});
