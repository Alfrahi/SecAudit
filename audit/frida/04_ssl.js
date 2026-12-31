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

  var _sslActionStackByTid = {};

  // The only reliable signal that a WebView accepted an invalid certificate
  // is an explicit call to SslErrorHandler.proceed().
  __install('android.webkit.SslErrorHandler', 240, function (SEH) {
    SEH.proceed.implementation = function () {
      var tid = _sslTid();
      var stack = _sslActionStackByTid[tid];
      if (stack && stack.length > 0) {
        stack[stack.length - 1] = 'proceed';
      }
      if (!(_unpinProceedDepth[tid] > 0)) {
        __send('ssl', { event: 'SslErrorHandler.proceed', action: 'proceed' });
      }
      return this.proceed();
    };
    SEH.cancel.implementation = function () {
      var stack = _sslActionStackByTid[_sslTid()];
      if (stack && stack.length > 0) {
        stack[stack.length - 1] = 'cancel';
      }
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
      var sslTid = _sslTid();
      if (!_sslActionStackByTid[sslTid]) _sslActionStackByTid[sslTid] = [];
      _sslActionStackByTid[sslTid].push('unknown');
      var ret;
      var actionTaken = 'unknown';
      try {
        ret = this.onReceivedSslError(view, handler, error);
      } finally {
        var sslStack = _sslActionStackByTid[sslTid];
        if (sslStack && sslStack.length > 0) {
          actionTaken = sslStack.pop() || 'unknown';
          if (sslStack.length === 0) delete _sslActionStackByTid[sslTid];
        }
      }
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
      var facName = f ? (__safe(function () { return String(f.getClass().getName()); }, '') || '') : '';
      __send('ssl', { event: 'setDefaultSSLSocketFactory', factory: facName });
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

  function _hookCertificatePinnerOverload(ov, methodName, clsName) {
    if (!ov) return false;
    ov.implementation = function (host, peerCerts) {
      var self = this;
      var opts = (typeof __opts === 'function' ? __opts() : globalThis.__SEC) || {};
      var actualCls = clsName || __safe(function () {
        return (self && self.$className) ? String(self.$className) : '';
      }) || 'okhttp3.CertificatePinner';
      if (opts.unpin) {
        __send('ssl', {
          event: 'unpin_okhttp',
          cls: actualCls,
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
            cls: actualCls,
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
    return true;
  }

  function _hookCertificatePinnerMethod(methodObj, methodName, clsName) {
    if (!methodObj || !methodObj.overloads || !methodObj.overloads.length) return false;
    var hookedAny = false;
    methodObj.overloads.forEach(function (ov) {
      if (_hookCertificatePinnerOverload(ov, methodName, clsName)) {
        hookedAny = true;
      }
    });
    return hookedAny;
  }

  var _certPinnerCls = null;
  var _hookedPinnerClasses = {};

  function _useSslClass(name) {
    return __safe(function () {
      return Java.use(name);
    });
  }

  function _isPinnerCheckSignature(ov) {
    if (!ov || !ov.argumentTypes || ov.argumentTypes.length !== 2) return false;
    var ret = ov.returnType && ov.returnType.className ? String(ov.returnType.className) : 'void';
    if (ret !== 'void') return false;
    var a0 = ov.argumentTypes[0] && ov.argumentTypes[0].className ? String(ov.argumentTypes[0].className) : '';
    var a1 = ov.argumentTypes[1] && ov.argumentTypes[1].className ? String(ov.argumentTypes[1].className) : '';
    if (a0 !== 'java.lang.String') return false;
    return a1 === 'java.util.List' || a1 === 'kotlin.jvm.functions.Function0' || a1 === 'java.util.Collection';
  }

  function _hookPinnerClass(CP, clsName) {
    var key = clsName || 'okhttp3.CertificatePinner';
    if (!CP || _hookedPinnerClasses[key]) return false;
    _hookedPinnerClasses[key] = true;
    var hooked = false;
    if (_hookCertificatePinnerMethod(CP.check, 'check', key)) hooked = true;
    if (_hookCertificatePinnerMethod(CP['check$okhttp'], 'check$okhttp', key)) hooked = true;

    // R8/ProGuard may rename CertificatePinner.check / check$okhttp methods while
    // preserving their JVM parameter/return signatures.
    __safe(function () {
      var names = Object.keys(CP);
      for (var i = 0; i < names.length; i++) {
        var mName = names[i];
        if (!mName || mName === 'check' || mName === 'check$okhttp' || mName.charAt(0) === '$' || mName === 'class') continue;
        var mObj = CP[mName];
        if (!mObj || !mObj.overloads || !mObj.overloads.length) continue;
        for (var j = 0; j < mObj.overloads.length; j++) {
          var ov = mObj.overloads[j];
          if (_isPinnerCheckSignature(ov)) {
            if (_hookCertificatePinnerOverload(ov, mName, key)) hooked = true;
          }
        }
      }
    });
    return hooked;
  }

  function _looksLikeR8Pinner(cand) {
    if (!cand) return false;
    if (_certPinnerCls) {
      if (_certPinnerCls.class && cand.class && _certPinnerCls.class.isAssignableFrom) {
        if (__safe(function () { return _certPinnerCls.class.isAssignableFrom(cand.class); })) {
          return 'subclass';
        }
      }
      if (cand.$super === 'okhttp3.CertificatePinner' || cand.superclass === 'okhttp3.CertificatePinner') {
        return 'subclass';
      }
    }
    var hasCheckSig = false;
    var hasPinHelper = false;
    var hasPinSetAndCleaner = false;
    __safe(function () {
      var keys = Object.keys(cand);
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        var member = cand[k];
        if (!member || !member.overloads || !member.overloads.length) continue;
        for (var j = 0; j < member.overloads.length; j++) {
          var ov = member.overloads[j];
          if (_isPinnerCheckSignature(ov)) {
            hasCheckSig = true;
          }
          if (ov.argumentTypes && ov.argumentTypes.length === 1 &&
              ov.argumentTypes[0] && ov.argumentTypes[0].className === 'java.security.cert.Certificate' &&
              ov.returnType && ov.returnType.className === 'java.lang.String') {
            hasPinHelper = true;
          }
          if (ov.argumentTypes && ov.argumentTypes.length === 1 &&
              ov.argumentTypes[0] && ov.argumentTypes[0].className === 'java.lang.String' &&
              ov.returnType && ov.returnType.className === 'java.util.List') {
            hasPinHelper = true;
          }
        }
      }
      if (!hasPinHelper && cand.class && cand.class.getDeclaredFields) {
        var flds = cand.class.getDeclaredFields();
        var hasSet = false;
        var hasNonStd = false;
        for (var f = 0; f < flds.length; f++) {
          var ft = String(flds[f].getType().getName());
          if (ft === 'java.util.Set') hasSet = true;
          else if (ft.indexOf('java.') !== 0) hasNonStd = true;
        }
        if (hasSet && hasNonStd) hasPinSetAndCleaner = true;
      }
    });
    if (hasCheckSig && (hasPinHelper || hasPinSetAndCleaner)) {
      return 'r8_signature';
    }
    return false;
  }

  __install('okhttp3.CertificatePinner', 240, function (CP) {
    _certPinnerCls = CP;
    _hookPinnerClass(CP, 'okhttp3.CertificatePinner');
  }, true);

  __install('okhttp3.OkHttpClient$Builder', 240, function (OB) {
    if (OB.certificatePinner && OB.certificatePinner.overloads) {
      OB.certificatePinner.overloads.forEach(function (ov) {
        ov.implementation = function (pinner) {
          var pCls = __safe(function () {
            if (!pinner) return '';
            return pinner.$className ? String(pinner.$className) : String(pinner.getClass().getName());
          });
          if (pCls && !_hookedPinnerClasses[pCls]) {
            var pObj = _useSslClass(pCls);
            if (pObj) {
              _hookPinnerClass(pObj, pCls);
              __send('ssl', { event: 'okhttp_pinner_discovered', cls: pCls, via: 'OkHttpClient.Builder' });
            }
          }
          return ov.apply(this, arguments);
        };
      });
    }
    if (OB.hostnameVerifier && OB.hostnameVerifier.overloads) {
      OB.hostnameVerifier.overloads.forEach(function (ov) {
        ov.implementation = function (hv) {
          var hvCls = __safe(function () {
            if (!hv) return '';
            return hv.$className ? String(hv.$className) : String(hv.getClass().getName());
          });
          if (hvCls && hvCls !== 'okhttp3.internal.tls.OkHostnameVerifier') {
            var hvObj = _useSslClass(hvCls);
            if (hvObj && hvObj.verify) {
              hookHostnameVerifier(hvObj);
            }
          }
          return ov.apply(this, arguments);
        };
      });
    }
    if (OB.sslSocketFactory && OB.sslSocketFactory.overloads) {
      OB.sslSocketFactory.overloads.forEach(function (ov) {
        ov.implementation = function () {
          if (arguments.length > 1 && arguments[1]) {
            var tmArg = arguments[1];
            var tmCls = __safe(function () {
              return tmArg.$className ? String(tmArg.$className) : String(tmArg.getClass().getName());
            });
            if (tmCls && tmCls.indexOf('java.') !== 0 && tmCls.indexOf('javax.') !== 0) {
              var tmObj = _useSslClass(tmCls);
              if (tmObj && tmObj.checkServerTrusted) {
                hookTrustManager(tmObj, tmCls);
              }
            }
          }
          return ov.apply(this, arguments);
        };
      });
    }
  }, true);

  __install('okhttp3.internal.tls.OkHostnameVerifier', 240, function (OKHV) {
    hookHostnameVerifier(OKHV);
  }, true);

  __install('javax.net.ssl.SSLPeerUnverifiedException', 240, function (SPUE) {
    if (!SPUE.$init || !SPUE.$init.overloads) return;
    SPUE.$init.overloads.forEach(function (ov) {
      if (!ov.argumentTypes || ov.argumentTypes.length !== 1 ||
          String(ov.argumentTypes[0].className) !== 'java.lang.String') {
        return;
      }
      ov.implementation = function (msg) {
        var mStr = msg ? String(msg) : '';
        if (/certificate pinning failure|pin verification|pinned/i.test(mStr)) {
          __send('ssl', {
            event: 'pinning_failure_observed',
            message: __clip(mStr, 120)
          });
          var opts = (typeof __opts === 'function' ? __opts() : globalThis.__SEC) || {};
          if (opts.unpin) {
            var frame = __caller('javax.net.ssl.SSLPeerUnverifiedException');
            if (frame && frame.caller_cls && !_hookedPinnerClasses[frame.caller_cls]) {
              var cand = _useSslClass(frame.caller_cls);
              if (cand && _looksLikeR8Pinner(cand)) {
                _hookPinnerClass(cand, frame.caller_cls);
                __send('ssl', { event: 'okhttp_pinner_discovered', cls: frame.caller_cls, via: 'SSLPeerUnverifiedException' });
              }
            }
          }
        }
        return ov.apply(this, arguments);
      };
    });
  }, true);

  __install('org.chromium.net.CronetEngine$Builder', 240, function (CB) {
    if (!CB.addPublicKeyPins || !CB.addPublicKeyPins.overloads) return;
    CB.addPublicKeyPins.overloads.forEach(function (ov) {
      ov.implementation = function (host, pinsSha256) {
        var opts = (typeof __opts === 'function' ? __opts() : globalThis.__SEC) || {};
        var hStr = __clip(host ? String(host) : '', 120);
        if (opts.unpin) {
          __send('ssl', {
            event: 'unpin_accept',
            chain_len: 0,
            auth: 'cronet_java_pins',
            host: hStr
          });
          return this;
        }
        var res = ov.apply(this, arguments);
        var pCnt = __safe(function () { return pinsSha256 && pinsSha256.size ? pinsSha256.size() : -1; });
        __send('ssl', {
          event: 'pinning_active',
          method: 'CronetEngine.Builder.addPublicKeyPins',
          host: hStr,
          pins_count: typeof pCnt === 'number' ? pCnt : -1
        });
        return res;
      };
    });
  }, true);

  var _pinnerScanDone = false;
  function _discoverObfuscatedPinners() {
    if (_pinnerScanDone) return;
    _pinnerScanDone = true;
    if (typeof Java === 'undefined' || typeof Java.enumerateLoadedClasses !== 'function') return;
    __perf(function () {
      try {
        var cands = [];
        Java.enumerateLoadedClasses({
          onMatch: function (c) {
            if (!c || typeof c !== 'string' || c.charAt(0) === '[') return;
            var isOkhttp = c.indexOf('okhttp3.') === 0 || c.indexOf('.okhttp3.') !== -1;
            if (!isOkhttp && _isFrameworkFrame(c)) return;
            if (c.indexOf('$') !== -1 && c.indexOf('CertificatePinner') === -1) return;
            if (cands.length < 1500) cands.push(c);
          },
          onComplete: function () {
            for (var i = 0; i < cands.length; i++) {
              var c = cands[i];
              if (_hookedPinnerClasses[c]) continue;
              var cand = _useSslClass(c);
              if (!cand) continue;
              var reason = _looksLikeR8Pinner(cand);
              if (reason) {
                if (_hookPinnerClass(cand, c)) {
                  __send('ssl', { event: 'okhttp_pinner_discovered', cls: c, via: reason });
                }
              }
            }
          }
        });
      } catch (e) {}
    });
  }
  setTimeout(_discoverObfuscatedPinners, 1500);
});

// ---------------- Native TLS (libssl / BoringSSL / Flutter / Cronet) --------
__registerNative(function () {
  var _hookedNativeModules = {};
  var _hookedNativeAddrs = {};

  function _secOpts() {
    return (typeof __opts === 'function' ? __opts() : globalThis.__SEC) || {};
  }

  function _baseModName(nameOrPath) {
    var s = String(nameOrPath || '');
    var idx = s.lastIndexOf('/');
    return (idx !== -1 ? s.slice(idx + 1) : s).toLowerCase();
  }

  function _isNativeTlsModule(mod) {
    if (!mod || !mod.name) return false;
    var b = _baseModName(mod.name);
    return /^lib(?:ssl|boringssl|conscrypt_jni|flutter|cronet[^/]*).*\.so$/i.test(b) ||
      b === 'libssl.so' || b === 'libboringssl.so' || b === 'libflutter.so';
  }

  function _attachOnce(addr, label, callbacks) {
    if (!addr || __isNullPtr(addr)) return false;
    if (typeof Interceptor === 'undefined' || typeof Interceptor.attach !== 'function') return false;
    var key = String(addr);
    if (_hookedNativeAddrs[key]) return true;
    _hookedNativeAddrs[key] = true;
    try {
      Interceptor.attach(addr, callbacks);
      return true;
    } catch (e) {
      delete _hookedNativeAddrs[key];
      __send('_util', { event: 'installer_error', cls: label, msg: String(e) });
      return false;
    }
  }

  function _hookBoringCustomVerifyCb(cbPtr, modName, viaSym) {
    return _attachOnce(cbPtr, modName + ':' + viaSym + ':cb', {
      onLeave: function (retval) {
        var opts = _secOpts();
        if (opts.unpin) {
          retval.replace(ptr(0)); // ssl_verify_ok = 0
          __send('ssl', {
            event: 'unpin_accept',
            chain_len: 0,
            auth: 'boringssl_custom_verify',
            module: modName,
            symbol: viaSym
          });
          return;
        }
        var code = __toInt32(retval);
        __send('ssl', {
          event: 'native_ssl_verify',
          module: modName,
          symbol: viaSym,
          mode: 'custom_verify',
          outcome: code === 0 ? 'accepted' : 'rejected',
          verified: code === 0,
          verify_code: code
        });
      }
    });
  }

  function _hookOpenSslVerifyCb(cbPtr, modName, viaSym) {
    return _attachOnce(cbPtr, modName + ':' + viaSym + ':cb', {
      onLeave: function (retval) {
        var opts = _secOpts();
        if (opts.unpin) {
          retval.replace(ptr(1)); // OpenSSL verify_callback: 1 = accept
          __send('ssl', {
            event: 'unpin_accept',
            chain_len: 0,
            auth: 'libssl_verify_cb',
            module: modName,
            symbol: viaSym
          });
          return;
        }
        var ok = __toInt32(retval) !== 0;
        __send('ssl', {
          event: 'native_ssl_verify',
          module: modName,
          symbol: viaSym,
          mode: 'verify_cb',
          outcome: ok ? 'accepted' : 'rejected',
          verified: ok
        });
      }
    });
  }

  function _hookSessionVerifyChain(addr, modName, symName) {
    return _attachOnce(addr, modName + ':' + symName, {
      onLeave: function (retval) {
        var opts = _secOpts();
        if (opts.unpin) {
          retval.replace(ptr(1)); // ssl_crypto_x509_session_verify_cert_chain returns 1 on success
          __send('ssl', {
            event: 'unpin_accept',
            chain_len: 0,
            auth: modName.toLowerCase().indexOf('flutter') !== -1 ? 'flutter_boringssl' : 'boringssl_session_verify',
            module: modName,
            symbol: symName
          });
          return;
        }
        var ok = __toInt32(retval) !== 0;
        __send('ssl', {
          event: 'native_ssl_verify',
          module: modName,
          symbol: symName,
          mode: 'session_verify_cert_chain',
          outcome: ok ? 'accepted' : 'rejected',
          verified: ok
        });
      }
    });
  }

  var _BORINGSSL_VERIFY_PATTERNS = {
    arm64: [
      'ff 83 01 d1 fa 67 01 a9 f8 5f 02 a9 f6 57 03 a9 f4 4f 04 a9 fd 7b 05 a9 fd 43 01 91 f5 03 00 aa',
      'ff 03 05 d1 fc 6f 0f a9 f8 5f 10 a9 f6 57 11 a9 f4 4f 12 a9 fd 7b 13 a9 fd c3 04 91',
      'f8 5f bc a9 f6 57 01 a9 f4 4f 02 a9 fd 7b 03 a9 fd c3 00 91'
    ],
    arm: [
      '2d e9 f0 4f 85 b0 ?? 46'
    ],
    x64: [
      '55 41 57 41 56 41 55 41 54 53 48 83 ec ?? 49 89 ?? 48 8b ?? ?? 00 00 00'
    ]
  };

  function _findDebugSymbol(mod, symName) {
    return __safe(function () {
      var syms = null;
      if (mod && typeof mod.enumerateSymbols === 'function') {
        syms = mod.enumerateSymbols();
      } else if (typeof Module !== 'undefined' && typeof Module.enumerateSymbols === 'function') {
        syms = Module.enumerateSymbols(mod.name);
      }
      if (!syms) return null;
      for (var i = 0; i < syms.length; i++) {
        if (syms[i] && syms[i].name === symName && !__isNullPtr(syms[i].address)) {
          return syms[i].address;
        }
      }
      return null;
    });
  }

  function _scanBoringSslPattern(mod) {
    if (typeof Memory === 'undefined' || typeof Memory.scanSync !== 'function') return { addr: null, reason: 'no_memory_scan', count: 0 };
    if (typeof Process === 'undefined' || !Process.arch) return { addr: null, reason: 'unknown_arch', count: 0 };
    var patterns = _BORINGSSL_VERIFY_PATTERNS[Process.arch];
    if (!patterns || !patterns.length) return { addr: null, reason: 'unsupported_arch', count: 0 };
    var ranges = __safe(function () {
      if (mod && typeof mod.enumerateRanges === 'function') return mod.enumerateRanges('r-x');
      return null;
    });
    if (!ranges || !ranges.length) return { addr: null, reason: 'no_exec_ranges', count: 0 };

    for (var p = 0; p < patterns.length; p++) {
      var hits = [];
      for (var r = 0; r < ranges.length; r++) {
        var rng = ranges[r];
        if (!rng || !rng.base || !rng.size) continue;
        var found = __safe(function () { return Memory.scanSync(rng.base, rng.size, patterns[p]); }) || [];
        for (var f = 0; f < found.length; f++) {
          if (found[f] && found[f].address) hits.push(found[f].address);
        }
      }
      if (hits.length === 1) {
        return { addr: hits[0], reason: 'pattern_unique', count: 1 };
      }
      if (hits.length > 1) {
        return { addr: null, reason: 'ambiguous_pattern_match', count: hits.length };
      }
    }
    return { addr: null, reason: 'no_exports_or_pattern_match', count: 0 };
  }

  function _inspectNativeTlsModule(mod) {
    if (!mod || !mod.name) return;
    var modKey = String(mod.name) + '@' + String(mod.base || '0');
    if (_hookedNativeModules[modKey]) return;
    _hookedNativeModules[modKey] = true;

    var modName = mod.name;
    var baseLower = _baseModName(modName);
    var opts = _secOpts();
    var hookedSyms = [];

    var customSyms = ['SSL_CTX_set_custom_verify', 'SSL_set_custom_verify'];
    for (var i = 0; i < customSyms.length; i++) {
      (function (cSym) {
        var cAddr = __findExport(mod, cSym);
        if (cAddr) {
          if (_attachOnce(cAddr, modName + ':' + cSym, {
            onEnter: function (args) {
              var curOpts = _secOpts();
              var cb = args[2];
              var mode = __toInt32(args[1]);
              if (curOpts.unpin) {
                if (__isNullPtr(cb) && mode !== 0) args[1] = ptr(0);
              } else {
                __send('ssl', {
                  event: 'native_ssl_set_verify',
                  module: modName,
                  symbol: cSym,
                  mode: mode,
                  verify_peer: (mode & 1) !== 0,
                  has_callback: !__isNullPtr(cb)
                });
              }
              if (!__isNullPtr(cb)) {
                _hookBoringCustomVerifyCb(cb, modName, cSym);
              }
            }
          })) {
            hookedSyms.push(cSym);
          }
        }
      })(customSyms[i]);
    }

    var stdSyms = ['SSL_CTX_set_verify', 'SSL_set_verify'];
    for (var j = 0; j < stdSyms.length; j++) {
      var sSym = stdSyms[j];
      var sAddr = __findExport(mod, sSym);
      if (sAddr) {
        (function (symName) {
          if (_attachOnce(sAddr, modName + ':' + symName, {
            onEnter: function (args) {
              var curOpts = _secOpts();
              var origMode = __toInt32(args[1]);
              var cb = args[2];
              if (curOpts.unpin) {
                if (origMode !== 0) args[1] = ptr(0); // SSL_VERIFY_NONE
                if (!__isNullPtr(cb)) {
                  _hookOpenSslVerifyCb(cb, modName, symName);
                }
                __send('ssl', {
                  event: 'unpin_accept',
                  chain_len: 0,
                  auth: 'libssl_set_verify',
                  module: modName,
                  symbol: symName,
                  original_mode: origMode
                });
              } else {
                __send('ssl', {
                  event: 'native_ssl_set_verify',
                  module: modName,
                  symbol: symName,
                  mode: origMode,
                  verify_peer: (origMode & 1) !== 0,
                  has_callback: !__isNullPtr(cb)
                });
                if (!__isNullPtr(cb)) {
                  _hookOpenSslVerifyCb(cb, modName, symName);
                }
              }
            }
          })) {
            hookedSyms.push(symName);
          }
        })(sSym);
      }
    }

    var resAddr = __findExport(mod, 'SSL_get_verify_result');
    if (resAddr) {
      if (_attachOnce(resAddr, modName + ':SSL_get_verify_result', {
        onLeave: function (retval) {
          if (_secOpts().unpin && __toInt32(retval) !== 0) {
            retval.replace(ptr(0)); // X509_V_OK
            __send('ssl', {
              event: 'unpin_accept',
              chain_len: 0,
              auth: 'libssl_verify_result',
              module: modName,
              symbol: 'SSL_get_verify_result'
            });
          }
        }
      })) {
        hookedSyms.push('SSL_get_verify_result');
      }
    }

    var sessSym = 'ssl_crypto_x509_session_verify_cert_chain';
    var sessAddr = __findExport(mod, sessSym) || _findDebugSymbol(mod, sessSym);
    if (sessAddr) {
      if (_hookSessionVerifyChain(sessAddr, modName, sessSym)) {
        hookedSyms.push(sessSym);
      }
    }

    // Explicit gated offset fallback (e.g. opts.nativeSslOffsets['libflutter.so'])
    if (hookedSyms.length === 0 && opts.unpin && opts.nativeSslOffsets && mod.base) {
      var rawOff = opts.nativeSslOffsets[modName] !== undefined ? opts.nativeSslOffsets[modName] : opts.nativeSslOffsets[baseLower];
      if (rawOff !== undefined && rawOff !== null) {
        var offNum = typeof rawOff === 'number' ? rawOff : parseInt(String(rawOff), 16);
        if (!isNaN(offNum) && offNum >= 0 && (!mod.size || offNum < mod.size)) {
          var offAddr = __safe(function () { return mod.base.add(offNum); });
          if (offAddr && _hookSessionVerifyChain(offAddr, modName, 'offset:' + offNum)) {
            hookedSyms.push('offset:' + offNum);
          }
        }
      }
    }

    // Gated BoringSSL pattern scan fallback for stripped libflutter.so / libcronet*.so
    var unavailReason = '';
    var matchCount = 0;
    var isFlutterOrCronet = baseLower.indexOf('flutter') !== -1 || baseLower.indexOf('cronet') !== -1;
    if (hookedSyms.length === 0 && isFlutterOrCronet) {
      if (opts.unpin || opts.nativePatternScan) {
        var scanRes = _scanBoringSslPattern(mod);
        if (scanRes.addr && _hookSessionVerifyChain(scanRes.addr, modName, 'pattern:ssl_crypto_x509_session_verify_cert_chain')) {
          hookedSyms.push('pattern:ssl_crypto_x509_session_verify_cert_chain');
        } else {
          unavailReason = scanRes.reason;
          matchCount = scanRes.count;
        }
      } else {
        unavailReason = 'stripped_symbols_unpin_disabled';
      }
    } else if (hookedSyms.length === 0) {
      unavailReason = 'no_matching_exports';
    }

    if (hookedSyms.length > 0) {
      __send('ssl', {
        event: 'native_ssl_hooked',
        module: modName,
        symbols: hookedSyms
      });
    } else if (baseLower.indexOf('conscrypt') === -1) {
      __send('ssl', {
        event: 'native_ssl_hook_unavailable',
        module: modName,
        reason: unavailReason || 'no_matching_exports',
        match_count: matchCount
      });
    }
  }

  var _nativeTlsInitDone = false;
  function _initNativeTlsHooks() {
    if (_nativeTlsInitDone) return;
    if (typeof Module === 'undefined' && typeof Process === 'undefined') return;
    _nativeTlsInitDone = true;
    globalThis.__SEC_NATIVE_TLS_ATTACHED = true;
    __watchModules(
      _isNativeTlsModule,
      _inspectNativeTlsModule,
      ['libssl.so', 'libboringssl.so', 'libconscrypt_jni.so', 'libflutter.so', 'libcronet.so']
    );
  }

  globalThis.__SEC_INIT_NATIVE_TLS = _initNativeTlsHooks;
  _initNativeTlsHooks();
});
