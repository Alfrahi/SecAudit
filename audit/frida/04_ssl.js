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
  var _arrayListCls = null;
  var _sslThreadCls = null;
  var _unpinProceedDepth = {};

  __install('java.util.ArrayList', 240, function (AL) {
    _arrayListCls = AL;
  }, true);

  __install('java.lang.Thread', 2, function (T) {
    _sslThreadCls = T;
  }, true);

  function _sslTid() {
    if (typeof Process !== 'undefined' && Process.getCurrentThreadId) {
      try { return String(Process.getCurrentThreadId()); } catch (e) {}
    }
    return __safe(function () {
      return _sslThreadCls && _sslThreadCls.currentThread
        ? String(_sslThreadCls.currentThread().getId())
        : null;
    }) || 'default';
  }

  function _toCertArrayList(chain) {
    return __safe(function () {
      if (!_arrayListCls) {
        _arrayListCls = __safe(function () { return Java.use('java.util.ArrayList'); });
      }
      if (!_arrayListCls) return null;
      var list = _arrayListCls.$new();
      if (chain) {
        if (typeof chain.size === 'function' && typeof chain.get === 'function') {
          var sz = chain.size();
          for (var j = 0; j < sz; j++) list.add(chain.get(j));
        } else if (typeof chain.length === 'number') {
          for (var i = 0; i < chain.length; i++) list.add(chain[i]);
        }
      }
      return list;
    });
  }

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
          var chainLen = __safe(function () { return chain ? chain.length : 0; });
          var info = {
            event: 'checkServerTrusted',
            chain_len: typeof chainLen === 'number' ? chainLen : 0,
            subject: __clip(__safe(function () {
              return chain && chain.length > 0 ? chain[0].getSubjectDN().getName() : '';
            }) || '', 120),
            trust_manager: __clip(__safe(function () {
              return (self && self.$className) ? String(self.$className) : (className || '');
            }) || (className || ''), 160)
          };
          var opts = __opts() || {};
          if (opts.unpin) {
            var hostArg = '';
            for (var aIdx = 2; aIdx < arguments.length; aIdx++) {
              if (typeof arguments[aIdx] === 'string') {
                hostArg = arguments[aIdx];
                break;
              }
            }
            var payload = {
              event: 'unpin_accept',
              chain_len: info.chain_len,
              auth: arguments.length > 1 ? arguments[1] : null,
              trust_manager: info.trust_manager
            };
            if (hostArg) payload.host = __clip(hostArg, 120);
            __send('ssl', payload);
            var retTypeName = (ov.returnType && ov.returnType.className) ? String(ov.returnType.className) : '';
            if (retTypeName === 'java.util.List') {
              var certList = _toCertArrayList(chain);
              if (certList !== null) return certList;
              return chain;
            }
            return;
          }
          try {
            var result = ov.apply(this, arguments);
            info.outcome = 'accepted';
            info.verified = true;
            __send('ssl', info);
            return result;
          } catch (e) {
            info.outcome = 'rejected';
            info.verified = false;
            info.error = __clip(__safe(function () { return String(e); }) || '', 160);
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
            }) || '', 160)
          };
          var opts = __opts() || {};
          if (opts.unpin) {
            __send('ssl', {
              event: 'unpin_hostname',
              verdict: true,
              outcome: 'accepted',
              host: __clip(host ? String(host) : '', 120),
              peer_host: info.peer_host
            });
            return true;
          }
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
            info.error = __clip(__safe(function () { return String(e); }) || '', 160);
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
      var tid = _sslTid();
      if (!(_unpinProceedDepth[tid] > 0)) {
        __send('ssl', { event: 'SslErrorHandler.proceed', action: 'proceed' });
      }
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
      var opts = __opts() || {};
      var clientCls = __clip(__safe(function () {
        return (self && self.$className) ? String(self.$className) : '';
      }) || '', 160) || '';
      if (opts.unpin && handler && handler.proceed) {
        __send('ssl', {
          event: 'unpin_accept',
          chain_len: 0,
          auth: 'webview',
          cls: clientCls || 'android.webkit.WebViewClient',
          method: 'onReceivedSslError',
          error: __clip(__safe(function () { return String(error.toString()); }) || '', 120)
        });
        var tid = _sslTid();
        _unpinProceedDepth[tid] = (_unpinProceedDepth[tid] || 0) + 1;
        try {
          return handler.proceed();
        } finally {
          var remaining = (_unpinProceedDepth[tid] || 1) - 1;
          if (remaining > 0) {
            _unpinProceedDepth[tid] = remaining;
          } else {
            delete _unpinProceedDepth[tid];
          }
        }
      }
      lastSslAction = 'unknown';
      var ret = this.onReceivedSslError(view, handler, error);
      var actionTaken = lastSslAction;
      __send('ssl', {
        event: 'WebViewClient.onReceivedSslError',
        action: actionTaken,
        cls: clientCls || 'android.webkit.WebViewClient',
        method: 'onReceivedSslError',
        error: __clip(__safe(function () { return String(error.toString()); }) || '', 120),
        handler: __clip(__safe(function () { return String(handler.getClass().getName()); }) || '', 160)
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

  function _hookConscryptVerifyChain(ov, self, args, baseInfo) {
    var opts = __opts() || {};
    if (opts.unpin) {
      var untrustedChain = args[0];
      var host = '';
      for (var idx = 1; idx < args.length; idx++) {
        if (typeof args[idx] === 'string') {
          host = args[idx];
        }
      }
      var chainLen = __safe(function () { return untrustedChain ? untrustedChain.length : 0; });
      __send('ssl', {
        event: 'unpin_accept',
        chain_len: typeof chainLen === 'number' ? chainLen : 0,
        auth: 'conscrypt',
        host: __clip(host, 120)
      });
      var retList = _toCertArrayList(untrustedChain);
      if (retList !== null) return retList;
      return untrustedChain;
    }
    try {
      var res = ov.apply(self, args);
      baseInfo.verified = true;
      __send('ssl', baseInfo);
      return res;
    } catch (e) {
      baseInfo.verified = false;
      baseInfo.error = __clip(__safe(function () { return String(e); }) || '', 160);
      __send('ssl', baseInfo);
      throw e;
    }
  }

  function _hookConscryptCheckTrustedRecursive(ov, self, args, idx) {
    var opts = __opts() || {};
    var chain = args[0];
    var chainLen = __safe(function () { return chain ? chain.length : 0; });
    var host = '';
    for (var i = 1; i < args.length; i++) {
      if (typeof args[i] === 'string' && args[i]) {
        host = args[i];
        break;
      }
    }
    if (opts.unpin) {
      var uPayload = {
        event: 'unpin_accept',
        chain_len: typeof chainLen === 'number' ? chainLen : 0,
        auth: 'conscrypt_checkTrustedRecursive',
        trust_manager: 'com.android.org.conscrypt.TrustManagerImpl'
      };
      if (host) uPayload.host = __clip(host, 120);
      __send('ssl', uPayload);
      var ret = _toCertArrayList(chain);
      return ret !== null ? ret : chain;
    }
    var info = {
      event: 'Conscrypt.TrustManagerImpl.checkTrustedRecursive',
      trust_manager: 'com.android.org.conscrypt.TrustManagerImpl',
      overload_index: idx,
      chain_len: typeof chainLen === 'number' ? chainLen : 0,
      host: __clip(host, 120)
    };
    try {
      var res = ov.apply(self, args);
      info.outcome = 'accepted';
      info.verified = true;
      __send('ssl', info);
      return res;
    } catch (e) {
      info.outcome = 'rejected';
      info.verified = false;
      info.error = __clip(__safe(function () { return String(e); }) || '', 160);
      __send('ssl', info);
      throw e;
    }
  }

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
                return _hookConscryptVerifyChain(ov, this, args, {
                  event: 'Conscrypt.TrustManagerImpl.verifyChain',
                  signature: sigStr,
                  args_count: args.length
                });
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
            return _hookConscryptVerifyChain(ov, this, args, {
              event: 'Conscrypt.TrustManagerImpl.verifyChain',
              overload_index: idx,
              args_count: args.length
            });
          };
        });
      }
    }
    if (Pix.checkTrustedRecursive && Pix.checkTrustedRecursive.overloads && Pix.checkTrustedRecursive.overloads.length) {
      Pix.checkTrustedRecursive.overloads.forEach(function (ov, idx) {
        ov.implementation = function () {
          return _hookConscryptCheckTrustedRecursive(ov, this, arguments, idx);
        };
      });
      __send('ssl', { event: 'conscrypt_hooked', signature: 'checkTrustedRecursive' });
    }
  }, true);

  __install('android.security.net.config.NetworkSecurityTrustManager', 240, function (NSTM) {
    if (NSTM.checkPins && NSTM.checkPins.overloads && NSTM.checkPins.overloads.length) {
      NSTM.checkPins.overloads.forEach(function (ov) {
        ov.implementation = function (chain) {
          var opts = __opts() || {};
          var chainLen = __safe(function () {
            if (!chain) return 0;
            if (typeof chain.size === 'function') return chain.size();
            return typeof chain.length === 'number' ? chain.length : 0;
          });
          if (opts.unpin) {
            __send('ssl', {
              event: 'unpin_accept',
              chain_len: typeof chainLen === 'number' ? chainLen : 0,
              auth: 'network_security_config_checkPins',
              trust_manager: 'android.security.net.config.NetworkSecurityTrustManager'
            });
            return;
          }
          var info = {
            event: 'NetworkSecurityTrustManager.checkPins',
            trust_manager: 'android.security.net.config.NetworkSecurityTrustManager',
            chain_len: typeof chainLen === 'number' ? chainLen : 0,
            pin_enforced: true
          };
          try {
            var res = ov.apply(this, arguments);
            info.outcome = 'accepted';
            info.verified = true;
            __send('ssl', info);
            return res;
          } catch (e) {
            info.outcome = 'rejected';
            info.verified = false;
            info.error = __clip(__safe(function () { return String(e); }) || '', 160);
            __send('ssl', info);
            throw e;
          }
        };
      });
    }
    if (NSTM.checkServerTrusted) {
      hookTrustManager(NSTM, 'android.security.net.config.NetworkSecurityTrustManager');
    }
  }, true);

  __install('android.security.net.config.RootTrustManager', 240, function (RTM) {
    if (RTM.checkServerTrusted) {
      hookTrustManager(RTM, 'android.security.net.config.RootTrustManager');
    }
  }, true);

  function _hookCertificatePinnerMethod(methodObj, methodName) {
    if (!methodObj || !methodObj.overloads || !methodObj.overloads.length) return;
    methodObj.overloads.forEach(function (ov) {
      ov.implementation = function (host, peerCerts) {
        var opts = __opts() || {};
        if (opts.unpin) {
          __send('ssl', {
            event: 'unpin_okhttp',
            method: methodName,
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
              method: methodName,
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

  __install('okhttp3.CertificatePinner', 240, function (CP) {
    _hookCertificatePinnerMethod(CP.check, 'check');
    _hookCertificatePinnerMethod(CP['check$okhttp'], 'check$okhttp');
  }, true);

  __install('okhttp3.internal.tls.OkHostnameVerifier', 240, function (OKHV) {
    hookHostnameVerifier(OKHV);
  }, true);
});
