/* 01_crypto.js - cipher/hash/key material observation.
 *
 * The app usually loads these classes on first use, i.e. *after* our
 * installer has run, so every class hook goes through the retrying
 * __install() from _util.js: a bare Java.use() in a try/catch would fail
 * silently and a never-loaded class reports hook_unavailable
 * (DYN-COVERAGE-GAP) instead of disappearing.
 */
__register(function () {
  // Cipher.UNWRAP_MODE is 4 and must not be folded into WRAP: the report
  // distinguishes wrapping (the app protects a key) from unwrapping.
  function _modeName(m) {
    if (m === 1) return 'ENCRYPT';
    if (m === 2) return 'DECRYPT';
    if (m === 3) return 'WRAP';
    if (m === 4) return 'UNWRAP';
    return 'MODE:' + m;
  }

  // One payload for every Cipher.init overload that takes a Key, so a
  // SecureRandom in the signature does not lose the observation.  __safe()
  // ignores a default argument and yields null on failure, which is the
  // wanted outcome here: a null fromKeystore never asserts a non-Keystore
  // key, so an instrumentation failure cannot manufacture a finding.
  function _keyInitPayload(m, k) {
    return {
      event: 'Cipher.init',
      mode: _modeName(m),
      key: __safe(function () { return k.getAlgorithm(); }),
      keylen: __safe(function () { return k.getEncoded() ? k.getEncoded().length : 0; }),
      fromKeystore: _keyStoreFlag(k),
      has_params: false
    };
  }

  __install('javax.crypto.Cipher', 240, function (Cipher) {
    Cipher.getInstance.overload('java.lang.String').implementation = function (t) {
      __send('crypto', { event: 'Cipher.getInstance', transformation: t });
      return this.getInstance(t);
    };
    Cipher.init.overload('int', 'java.security.Key').implementation = function (m, k) {
      __send('crypto', _keyInitPayload(m, k));
      return this.init(m, k);
    };
    // init(int, Key, SecureRandom): same observation, random source not reported.
    Cipher.init.overload('int', 'java.security.Key', 'java.security.SecureRandom')
      .implementation = function (m, k, r) {
        __send('crypto', _keyInitPayload(m, k));
        return this.init(m, k, r);
      };
    // init(int, java.security.cert.Certificate): encrypts (or wraps) to the certificate's public
    // key - public material by definition, so report the mode and the
    // certificate type, never a key length or key material.
    Cipher.init.overload('int', 'java.security.cert.Certificate')
      .implementation = function (m, cert) {
        __send('crypto', {
          event: 'Cipher.init+cert',
          mode: _modeName(m),
          cert_type: __safe(function () { return String(cert.getType()); })
        });
        return this.init(m, cert);
      };
    Cipher.init.overload('int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec')
      .implementation = function (m, k, p) {
        var paramClass = __safe(function () {
          if (!p) return '';
          if (p.$className) return String(p.$className);
          return String(p.getClass().getName());
        }) || '';
        var ksFlag = _keyStoreFlag(k);
        var payload = {
          event: 'Cipher.init+params',
          mode: _modeName(m),
          key: __safe(function () { return k.getAlgorithm(); }, 'n/a'),
          fromKeystore: ksFlag === true,
          params: __clip(__safe(function () { return p ? p.toString() : ''; }, ''), 120),
          has_params: true,
          param_class: paramClass
        };
        if (paramClass && (paramClass.indexOf('IvParameterSpec') !== -1 || paramClass.indexOf('GCMParameterSpec') !== -1)) {
          var ivInfo = __safe(function () {
            var ivBytes = null;
            if (p.getIV) {
              try { ivBytes = p.getIV(); } catch (e0) {}
            }
            if (!ivBytes) {
              try {
                if (paramClass.indexOf('IvParameterSpec') !== -1) {
                  ivBytes = Java.cast(p, Java.use('javax.crypto.spec.IvParameterSpec')).getIV();
                } else if (paramClass.indexOf('GCMParameterSpec') !== -1) {
                  ivBytes = Java.cast(p, Java.use('javax.crypto.spec.GCMParameterSpec')).getIV();
                }
              } catch (e1) {
                try {
                  var fld = p.getClass().getDeclaredField('iv');
                  fld.setAccessible(true);
                  ivBytes = fld.get(p);
                } catch (e2) {}
              }
            }
            if (ivBytes && ivBytes.length !== undefined) {
              var allZero = true;
              for (var i = 0; i < ivBytes.length; i++) {
                if (ivBytes[i] !== 0) { allZero = false; break; }
              }
              return { len: ivBytes.length, all_zero: allZero };
            }
            return null;
          });
          if (ivInfo) {
            payload.iv_len = ivInfo.len;
            payload.iv_all_zero = ivInfo.all_zero;
          }
        }
        __send('crypto', payload);
        return this.init(m, k, p);
      };
    Cipher.doFinal.overload('[B').implementation = function (input) {
      var out = this.doFinal(input);
      __send('crypto', {
        event: 'Cipher.doFinal',
        // the ciphertext is never reported; its length is enough to
        // correlate this call with the init it belongs to
        in: 'len ' + input.length,
        out_len: __safe(function () { return out.length; }, -1)
      });
      return out;
    };
  });

  __install('javax.crypto.spec.SecretKeySpec', 240, function (SKKS) {
    SKKS.$init.overload('[B', 'java.lang.String').implementation = function (b, a) {
      __send('crypto', {
        event: 'SecretKeySpec',
        algorithm: a,
        keybytes_len: b.length,
        // Never log the raw bytes; report length + entropy hint only.
        looks_ascii: !!(b && b.length > 0 && b[0] >= 32 && b[0] < 127)
      });
      return this.$init(b, a);
    };
  });

  __install('java.security.MessageDigest', 240, function (MD) {
    // getInstance() is overloaded ((String) and (String, String)); without
    // an explicit overload the bridge refuses the replacement, which was
    // reported as DYN-HOOK-ERROR on Android 15 and silently dropped before.
    MD.getInstance.overload('java.lang.String').implementation = function (alg) {
      __send('crypto', { event: 'MessageDigest.getInstance', algorithm: alg });
      return this.getInstance(alg);
    };
    MD.getInstance.overload('java.lang.String', 'java.lang.String').implementation =
      function (alg, provider) {
        __send('crypto', { event: 'MessageDigest.getInstance',
                           algorithm: alg, provider: provider });
        return this.getInstance(alg, provider);
      };
  });

  __install('android.security.keystore.KeyGenParameterSpec$Builder', 240, function (KGPB) {
    if (KGPB.setUserAuthenticationRequired) {
      try {
        KGPB.setUserAuthenticationRequired.overload('boolean').implementation = function (req) {
          __send('crypto', {
            event: 'KeyGenParameterSpec.Builder',
            user_auth: !!req
          });
          return this.setUserAuthenticationRequired(req);
        };
      } catch (e1) {}
    }
    if (KGPB.setInvalidatedByBiometricEnrollment) {
      try {
        KGPB.setInvalidatedByBiometricEnrollment.overload('boolean').implementation = function (inv) {
          __send('crypto', {
            event: 'KeyGenParameterSpec.Builder',
            biometric_invalidation: !!inv
          });
          return this.setInvalidatedByBiometricEnrollment(inv);
        };
      } catch (e2) {}
    }
  });

  var _pbeKeySpecCls = null;
  var _cryptoThreadCls = null;
  var _activeSeedDepth = {};

  __install('javax.crypto.spec.PBEKeySpec', 240, function (PBE) {
    _pbeKeySpecCls = PBE;
  }, true);

  __install('java.lang.Thread', 2, function (T) {
    _cryptoThreadCls = T;
  }, true);

  function _cryptoTid() {
    if (typeof Process !== 'undefined' && Process.getCurrentThreadId) {
      try { return String(Process.getCurrentThreadId()); } catch (e) {}
    }
    return __safe(function () {
      return _cryptoThreadCls && _cryptoThreadCls.currentThread
        ? String(_cryptoThreadCls.currentThread().getId())
        : null;
    }) || 'default';
  }

  function _useCryptoClass(name) {
    return __safe(function () {
      return Java.use(name);
    });
  }

  function _keyStoreFlag(k) {
    return __safe(function () {
      if (!k) return null;
      var kn = String(k.$className ? k.$className : (k.getClass ? k.getClass().getName() : ''));
      return kn.indexOf('AndroidKeyStore') !== -1 ||
        kn.indexOf('android.security.keystore') === 0 ||
        kn.indexOf('StrongBox') !== -1;
    });
  }

  __install('javax.crypto.SecretKeyFactory', 240, function (SKF) {
    if (SKF.getInstance) {
      try {
        var skfGet1 = SKF.getInstance.overload('java.lang.String');
        skfGet1.implementation = function (alg) {
          __send('crypto', {
            event: 'SecretKeyFactory.getInstance',
            cls: 'javax.crypto.SecretKeyFactory',
            method: 'getInstance',
            algorithm: alg
          });
          return skfGet1.apply(this, arguments);
        };
      } catch (e1) {}
      try {
        var skfGet2 = SKF.getInstance.overload('java.lang.String', 'java.lang.String');
        skfGet2.implementation = function (alg, provider) {
          __send('crypto', {
            event: 'SecretKeyFactory.getInstance',
            cls: 'javax.crypto.SecretKeyFactory',
            method: 'getInstance',
            algorithm: alg,
            provider: provider
          });
          return skfGet2.apply(this, arguments);
        };
      } catch (e2) {}
    }
    if (SKF.generateSecret) {
      try {
        var skfGenOv = SKF.generateSecret.overload('java.security.spec.KeySpec');
        skfGenOv.implementation = function (spec) {
          var self = this;
          var skfAlg = __safe(function () { return self.getAlgorithm ? String(self.getAlgorithm()) : ''; }) || '';
          var specCls = __safe(function () {
            if (!spec) return '';
            return spec.$className ? String(spec.$className) : String(spec.getClass().getName());
          }) || '';
          var payload = {
            event: 'SecretKeyFactory.generateSecret',
            cls: 'javax.crypto.SecretKeyFactory',
            method: 'generateSecret',
            algorithm: skfAlg,
            key_spec_class: specCls
          };
          if (spec && (specCls.indexOf('PBEKeySpec') !== -1 || typeof spec.getIterationCount === 'function')) {
            var pbeInfo = __safe(function () {
              var pbe = spec;
              if (typeof pbe.getIterationCount !== 'function') {
                var castCls = _pbeKeySpecCls || _useCryptoClass('javax.crypto.spec.PBEKeySpec');
                if (castCls) {
                  _pbeKeySpecCls = castCls;
                  if (typeof Java !== 'undefined' && Java.cast) {
                    pbe = Java.cast(spec, castCls);
                  }
                }
              }
              var iters = pbe.getIterationCount ? pbe.getIterationCount() : null;
              var klen = pbe.getKeyLength ? pbe.getKeyLength() : null;
              var salt = pbe.getSalt ? pbe.getSalt() : null;
              var slen = (salt && salt.length !== undefined) ? salt.length : 0;
              return {
                iterations: typeof iters === 'number' ? iters : null,
                key_len: typeof klen === 'number' ? klen : null,
                salt_len: slen
              };
            });
            if (pbeInfo) {
              if (pbeInfo.iterations !== null) {
                payload.iterations = pbeInfo.iterations;
                payload.low_iterations = pbeInfo.iterations > 0 && pbeInfo.iterations < 10000;
              }
              if (pbeInfo.key_len !== null) payload.key_len = pbeInfo.key_len;
              payload.salt_len = pbeInfo.salt_len;
              payload.has_salt = pbeInfo.salt_len > 0;
            }
          }
          __send('crypto', payload);
          return skfGenOv.apply(this, arguments);
        };
      } catch (e3) {}
    }
  });

  __install('javax.crypto.Mac', 240, function (Mac) {
    if (Mac.getInstance) {
      try {
        var macGet1 = Mac.getInstance.overload('java.lang.String');
        macGet1.implementation = function (alg) {
          __send('crypto', {
            event: 'Mac.getInstance',
            cls: 'javax.crypto.Mac',
            method: 'getInstance',
            algorithm: alg
          });
          return macGet1.apply(this, arguments);
        };
      } catch (e1) {}
      try {
        var macGet2 = Mac.getInstance.overload('java.lang.String', 'java.lang.String');
        macGet2.implementation = function (alg, provider) {
          __send('crypto', {
            event: 'Mac.getInstance',
            cls: 'javax.crypto.Mac',
            method: 'getInstance',
            algorithm: alg,
            provider: provider
          });
          return macGet2.apply(this, arguments);
        };
      } catch (e2) {}
    }
    if (Mac.init) {
      function _emitMacInit(selfObj, k, params) {
        var encLen = __safe(function () {
          var enc = k && k.getEncoded ? k.getEncoded() : null;
          return enc && enc.length !== undefined ? enc.length : 0;
        });
        var paramClass = params ? (__safe(function () {
          return params.$className ? String(params.$className) : String(params.getClass().getName());
        }) || '') : '';
        var payload = {
          event: 'Mac.init',
          cls: 'javax.crypto.Mac',
          method: 'init',
          algorithm: __safe(function () { return selfObj.getAlgorithm ? String(selfObj.getAlgorithm()) : ''; }) || '',
          key: __safe(function () { return k && k.getAlgorithm ? String(k.getAlgorithm()) : null; }),
          keylen: typeof encLen === 'number' ? encLen : 0,
          fromKeystore: _keyStoreFlag(k),
          has_params: !!params
        };
        if (paramClass) payload.param_class = paramClass;
        __send('crypto', payload);
      }
      try {
        var macInit1 = Mac.init.overload('java.security.Key');
        macInit1.implementation = function (k) {
          _emitMacInit(this, k, null);
          return macInit1.apply(this, arguments);
        };
      } catch (e3) {}
      try {
        var macInit2 = Mac.init.overload('java.security.Key', 'java.security.spec.AlgorithmParameterSpec');
        macInit2.implementation = function (k, p) {
          _emitMacInit(this, k, p);
          return macInit2.apply(this, arguments);
        };
      } catch (e4) {}
    }
  });

  __install('java.security.Signature', 240, function (Sig) {
    if (Sig.getInstance) {
      try {
        var sigGet1 = Sig.getInstance.overload('java.lang.String');
        sigGet1.implementation = function (alg) {
          __send('crypto', {
            event: 'Signature.getInstance',
            cls: 'java.security.Signature',
            method: 'getInstance',
            algorithm: alg
          });
          return sigGet1.apply(this, arguments);
        };
      } catch (e1) {}
      try {
        var sigGet2 = Sig.getInstance.overload('java.lang.String', 'java.lang.String');
        sigGet2.implementation = function (alg, provider) {
          __send('crypto', {
            event: 'Signature.getInstance',
            cls: 'java.security.Signature',
            method: 'getInstance',
            algorithm: alg,
            provider: provider
          });
          return sigGet2.apply(this, arguments);
        };
      } catch (e2) {}
    }
    if (Sig.initVerify) {
      try {
        var sigVerifyPk = Sig.initVerify.overload('java.security.PublicKey');
        sigVerifyPk.implementation = function (pk) {
          var self = this;
          __send('crypto', {
            event: 'Signature.initVerify',
            cls: 'java.security.Signature',
            method: 'initVerify',
            algorithm: __safe(function () { return self.getAlgorithm ? String(self.getAlgorithm()) : ''; }) || '',
            key: __safe(function () { return pk && pk.getAlgorithm ? String(pk.getAlgorithm()) : null; })
          });
          return sigVerifyPk.apply(this, arguments);
        };
      } catch (e3) {}
      try {
        var sigVerifyCert = Sig.initVerify.overload('java.security.cert.Certificate');
        sigVerifyCert.implementation = function (cert) {
          var self = this;
          __send('crypto', {
            event: 'Signature.initVerify',
            cls: 'java.security.Signature',
            method: 'initVerify',
            algorithm: __safe(function () { return self.getAlgorithm ? String(self.getAlgorithm()) : ''; }) || '',
            cert_type: __safe(function () { return cert && cert.getType ? String(cert.getType()) : null; })
          });
          return sigVerifyCert.apply(this, arguments);
        };
      } catch (e4) {}
    }
    if (Sig.initSign) {
      function _emitSigInitSign(selfObj, k) {
        __send('crypto', {
          event: 'Signature.initSign',
          cls: 'java.security.Signature',
          method: 'initSign',
          algorithm: __safe(function () { return selfObj.getAlgorithm ? String(selfObj.getAlgorithm()) : ''; }) || '',
          key: __safe(function () { return k && k.getAlgorithm ? String(k.getAlgorithm()) : null; }),
          fromKeystore: _keyStoreFlag(k)
        });
      }
      try {
        var sigSign1 = Sig.initSign.overload('java.security.PrivateKey');
        sigSign1.implementation = function (pk) {
          _emitSigInitSign(this, pk);
          return sigSign1.apply(this, arguments);
        };
      } catch (e5) {}
      try {
        var sigSign2 = Sig.initSign.overload('java.security.PrivateKey', 'java.security.SecureRandom');
        sigSign2.implementation = function (pk, sr) {
          _emitSigInitSign(this, pk);
          return sigSign2.apply(this, arguments);
        };
      } catch (e6) {}
    }
    if (Sig.verify) {
      try {
        var sigVer1 = Sig.verify.overload('[B');
        sigVer1.implementation = function (sigBytes) {
          var self = this;
          var ok = sigVer1.apply(this, arguments);
          __send('crypto', {
            event: 'Signature.verify',
            cls: 'java.security.Signature',
            method: 'verify',
            algorithm: __safe(function () { return self.getAlgorithm ? String(self.getAlgorithm()) : ''; }) || '',
            sig_len: sigBytes && sigBytes.length !== undefined ? sigBytes.length : 0,
            verified: !!ok
          });
          return ok;
        };
      } catch (e7) {}
      try {
        var sigVer3 = Sig.verify.overload('[B', 'int', 'int');
        sigVer3.implementation = function (sigBytes, off, len) {
          var self = this;
          var ok = sigVer3.apply(this, arguments);
          __send('crypto', {
            event: 'Signature.verify',
            cls: 'java.security.Signature',
            method: 'verify',
            algorithm: __safe(function () { return self.getAlgorithm ? String(self.getAlgorithm()) : ''; }) || '',
            sig_len: typeof len === 'number' ? len : 0,
            verified: !!ok
          });
          return ok;
        };
      } catch (e8) {}
    }
  });

  __install('java.security.SecureRandom', 240, function (SR) {
    function _enterSeed() {
      var tid = _cryptoTid();
      var depth = _activeSeedDepth[tid] || 0;
      _activeSeedDepth[tid] = depth + 1;
      return { tid: tid, depth: depth };
    }
    function _exitSeed(tid) {
      var remaining = (_activeSeedDepth[tid] || 1) - 1;
      if (remaining > 0) {
        _activeSeedDepth[tid] = remaining;
      } else {
        delete _activeSeedDepth[tid];
      }
    }
    if (SR.$init) {
      try {
        var srInitOv = SR.$init.overload('[B');
        srInitOv.implementation = function (seed) {
          var self = this;
          var st = _enterSeed();
          if (st.depth === 0) {
            __send('crypto', {
              event: 'SecureRandom.setSeed',
              cls: 'java.security.SecureRandom',
              method: '$init',
              seed_type: 'bytes',
              seed_len: seed && seed.length !== undefined ? seed.length : 0,
              algorithm: __safe(function () { return self.getAlgorithm ? String(self.getAlgorithm()) : ''; }) || ''
            });
          }
          try {
            return srInitOv.apply(this, arguments);
          } finally {
            _exitSeed(st.tid);
          }
        };
      } catch (e1) {}
    }
    if (SR.setSeed) {
      try {
        var srSeedBytes = SR.setSeed.overload('[B');
        srSeedBytes.implementation = function (seed) {
          var self = this;
          var st = _enterSeed();
          if (st.depth === 0) {
            __send('crypto', {
              event: 'SecureRandom.setSeed',
              cls: 'java.security.SecureRandom',
              method: 'setSeed',
              seed_type: 'bytes',
              seed_len: seed && seed.length !== undefined ? seed.length : 0,
              algorithm: __safe(function () { return self.getAlgorithm ? String(self.getAlgorithm()) : ''; }) || ''
            });
          }
          try {
            return srSeedBytes.apply(this, arguments);
          } finally {
            _exitSeed(st.tid);
          }
        };
      } catch (e2) {}
      try {
        var srSeedLong = SR.setSeed.overload('long');
        srSeedLong.implementation = function (seed) {
          var self = this;
          var st = _enterSeed();
          if (st.depth === 0) {
            __send('crypto', {
              event: 'SecureRandom.setSeed',
              cls: 'java.security.SecureRandom',
              method: 'setSeed',
              seed_type: 'long',
              seed_len: 8,
              algorithm: __safe(function () { return self.getAlgorithm ? String(self.getAlgorithm()) : ''; }) || ''
            });
          }
          try {
            return srSeedLong.apply(this, arguments);
          } finally {
            _exitSeed(st.tid);
          }
        };
      } catch (e3) {}
    }
  });
});
