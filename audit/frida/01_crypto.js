/* 01_crypto.js - cipher/hash/key material observation. */
__register(function () {
  try {
    var Cipher = Java.use('javax.crypto.Cipher');
    Cipher.getInstance.overload('java.lang.String').implementation = function (t) {
      __send('crypto', { event: 'Cipher.getInstance', transformation: t });
      return this.getInstance(t);
    };
    Cipher.init.overload('int', 'java.security.Key').implementation = function (m, k) {
      __send('crypto', {
        event: 'Cipher.init',
        mode: m === 1 ? 'ENCRYPT' : m === 2 ? 'DECRYPT' : 'WRAP:' + m,
        key: __safe(function () { return k.getAlgorithm(); }, 'n/a'),
        keylen: __safe(function () { return k.getEncoded() ? k.getEncoded().length : 0; }, 0),
        fromKeystore: __safe(function () {
          return String(k.getClass().getName()).indexOf('AndroidKeyStore') !== -1;
        }, false)
      });
      return this.init(m, k);
    };
    Cipher.init.overload('int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec')
      .implementation = function (m, k, p) {
        __send('crypto', {
          event: 'Cipher.init+params',
          mode: m === 1 ? 'ENCRYPT' : 'DECRYPT',
          key: __safe(function () { return k.getAlgorithm(); }, 'n/a'),
          fromKeystore: __safe(function () {
            return String(k.getClass().getName()).indexOf('AndroidKeyStore') !== -1;
          }, false),
          params: __clip(__safe(function () { return p.toString(); }, ''), 120)
        });
        return this.init(m, k, p);
      };
    Cipher.doFinal.overload('[B').implementation = function (input) {
      var out = this.doFinal(input);
      __send('crypto', {
        event: 'Cipher.doFinal',
        in: __clip(__safe(function () { return Java.use('java.lang.String')
          .$new('UTF-8').valueOf ? '' : ''; }), 20) || ('len ' + input.length),
        out_len: __safe(function () { return out.length; }, -1)
      });
      return out;
    };
  } catch (e) { __send('crypto', { event: 'error', msg: String(e) }); }

  try {
    var SKKS = Java.use('javax.crypto.spec.SecretKeySpec');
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
  } catch (e) {}

  try {
    var MD = Java.use('java.security.MessageDigest');
    MD.getInstance.implementation = function (alg) {
      __send('crypto', { event: 'MessageDigest.getInstance', algorithm: alg });
      return this.getInstance(alg);
    };
  } catch (e) {}
});
