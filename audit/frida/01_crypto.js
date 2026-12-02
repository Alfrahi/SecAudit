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
      fromKeystore: __safe(function () {
        return String(k.getClass().getName()).indexOf('AndroidKeyStore') !== -1;
      }),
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
    // init(int, Certificate): encrypts (or wraps) to the certificate's public
    // key - public material by definition, so report the mode and the
    // certificate type, never a key length or key material.
    Cipher.init.overload('int', 'java.security.Certificate')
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
        var payload = {
          event: 'Cipher.init+params',
          mode: _modeName(m),
          key: __safe(function () { return k.getAlgorithm(); }, 'n/a'),
          fromKeystore: __safe(function () {
            var kn = (k && k.$className) ? k.$className : (k ? k.getClass().getName() : '');
            return String(kn).indexOf('AndroidKeyStore') !== -1;
          }, false),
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
});
