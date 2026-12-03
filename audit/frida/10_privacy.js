/* 10_privacy.js - privacy/auth surface: clipboard reads, biometric gates,
 * AccountManager tokens and installed-app enumeration.
 *
 * Observation only: every value that could itself be a secret is reported as
 * a flag or a type name, never its content (same policy as 08_logs.js).
 *
 * Two java-bridge realities this hook must handle, both learned on a device:
 *  - `__safe(fn)` calls fn() with no receiver, so every callback that needs
 *    `this` captures `self` first (hook bodies that only read parameters, like
 *    02_storage.js, never hit this).
 *  - Reads of Java *fields* return a `Java.Field` proxy, so `String()` on them
 *    prints the proxy, not the value; `__val()` unwraps them.
 *
 * Unlike 08_logs.js, the classes hooked here are usually loaded by the app
 * *later* than our installer runs (the app calls them from its own code), so a
 * bare Java.use() would fail silently.  install() retries until the class is
 * loaded and reports a class that never appears instead of swallowing it.
 */
__register(function () {
  // Unwrap a java-bridge field proxy to its JS value, safely.
  function __val(v) {
    try {
      if (v && typeof v === 'object' && 'value' in v) return String(v.value);
    } catch (e) {}
    return v;
  }

  // _util.__safe(fn) ignores a second argument and returns null on failure;
  // this form honours a default value.
  function __deft(fn, dflt) {
    var v = __safe(fn);
    return (v === null || v === undefined) ? dflt : v;
  }

  function install(name, attempts, apply) {
    var optional = arguments[3];
    var cls = __safe(function () { return Java.use(name); });
    if (cls) {
      try {
        apply(cls);
      } catch (e) {
        __send('_util', { event: 'installer_error', cls: name, msg: String(e) });
      }
      return;
    }
    if (attempts <= 0) {
      if (!optional) {
        __send('_util', { event: 'hook_unavailable', cls: name });
      }
      return;
    }
    setTimeout(function () {
      __perf(function () { install(name, attempts - 1, apply, optional); });
    }, 50);
  }

  // ---------------- clipboard reads (write side is IPC-CLIPBOARD-LEAK) ------
  install('android.content.ClipboardManager', 240, function (CB) {
    try {
      CB.getPrimaryClip.implementation = function () {
        var self = this, items = 0, label = '';
        items = __deft(function () {
          var c = self.getPrimaryClip();
          return c ? c.getItemCount() : 0;
        }, 0);
        label = __deft(function () {
          var c = self.getPrimaryClip();
          return (c && c.getDescription()) ? String(c.getDescription().getLabel()) : '';
        }, '');
        __send('privacy', {
          event: 'clipboard_read',
          items: items,
          // the label is app-chosen text: only its length and a keyword
          // flag may leave the device, never the label itself
          label_len: String(label).length,
          // report the flag, never the value
          sensitive: SENSITIVE.test(String(label))
        });
        return self.getPrimaryClip();
      };
    } catch (e) {}
    try {
      CB.getText.implementation = function () {
        var self = this, len = 0, text = '';
        text = __deft(function () { return String(self.getText()); }, '');
        len = __deft(function () { return String(self.getText()).length; }, 0);
        __send('privacy', {
          event: 'clipboard_read',
          items: 1,
          len: len,
          sensitive: SENSITIVE.test(text)
        });
        return self.getText();
      };
    } catch (e) {}
  });

  // ---------------- biometric gates -----------------------------------------
  // Both overloads: a crypto-bound call keeps the authentication bound to a
  // keystore key, an uncrypto-bound one only proves user presence.
  install('android.hardware.biometrics.BiometricPrompt', 240, function (BP) {
    try {
      BP.authenticate.overload(
          'android.hardware.biometrics.BiometricPrompt$CryptoObject',
          'android.os.CancellationSignal',
          'java.util.concurrent.Executor',
          'android.hardware.biometrics.BiometricPrompt$AuthenticationCallback')
        .implementation = function (crypto, signal, executor, callback) {
        __send('privacy', {
          event: 'biometric_authenticate',
          cls: 'android.hardware.biometrics.BiometricPrompt',
          crypto_object: !!crypto,
          auth_type: 'crypto_bound'
        });
        return this.authenticate(crypto, signal, executor, callback);
      };
    } catch (e) {}
    try {
      BP.authenticate.overload(
          'android.os.CancellationSignal',
          'java.util.concurrent.Executor',
          'android.hardware.biometrics.BiometricPrompt$AuthenticationCallback')
        .implementation = function (signal, executor, callback) {
        __send('privacy', {
          event: 'biometric_authenticate',
          cls: 'android.hardware.biometrics.BiometricPrompt',
          crypto_object: false,
          auth_type: 'presence_only'
        });
        return this.authenticate(signal, executor, callback);
      };
    } catch (e) {}
  });

  // Apps using the Jetpack library hit a different class with the same shape.
  install('androidx.biometric.BiometricPrompt', 240, function (BP) {
    try {
      BP.authenticate.overload(
          'androidx.biometric.BiometricPrompt$CryptoObject',
          'android.os.CancellationSignal',
          'java.util.concurrent.Executor',
          'androidx.biometric.BiometricPrompt$AuthenticationCallback')
        .implementation = function (crypto, signal, executor, callback) {
        __send('privacy', {
          event: 'biometric_authenticate',
          cls: 'androidx.biometric.BiometricPrompt',
          crypto_object: !!crypto
        });
        return this.authenticate(crypto, signal, executor, callback);
      };
    } catch (e) {}
  }, true);

  // Legacy fingerprint API (API 23-27 devices).
  install('android.hardware.fingerprint.FingerprintManager', 240, function (FM) {
    try {
      FM.authenticate.overload(
          'android.hardware.fingerprint.FingerprintManager$CryptoObject',
          'android.os.CancellationSignal',
          'android.hardware.fingerprint.FingerprintManager$AuthenticationCallback')
        .implementation = function (crypto, signal, callback) {
        __send('privacy', {
          event: 'biometric_authenticate',
          cls: 'android.hardware.fingerprint.FingerprintManager',
          crypto_object: !!crypto,
          legacy: true
        });
        return this.authenticate(crypto, signal, callback);
      };
    } catch (e) {}
  });

  // ---------------- AccountManager tokens -----------------------------------
  install('android.accounts.AccountManager', 240, function (AM) {
    // Every getAuthToken overload: the Activity form (a foreground prompt)
    // and the boolean notifyAuthFailure form (background work and services),
    // plus the deprecated 5-arg form.  Hooking only one of them let an app
    // request tokens through the others completely unobserved.
    function sendToken(op, account, authTokenType) {
      __send('privacy', {
        event: 'account_token',
        operation: op,
        // account/token *types* name the credential, never the value
        account_type: __clip(__val(account.type), 60),
        token_type: __clip(__val(authTokenType), 60)
      });
    }
    try {
      AM.getAuthToken.overload('android.accounts.Account',
                               'java.lang.String',
                               'android.os.Bundle',
                               'android.app.Activity',
                               'android.accounts.AccountManagerCallback',
                               'android.os.Handler')
        .implementation = function (account, authTokenType, bundle, activity, cb, handler) {
        sendToken('getAuthToken', account, authTokenType);
        return this.getAuthToken(account, authTokenType, bundle, activity, cb, handler);
      };
    } catch (e) {}
    try {
      AM.getAuthToken.overload('android.accounts.Account',
                               'java.lang.String',
                               'android.os.Bundle',
                               'boolean',
                               'android.accounts.AccountManagerCallback',
                               'android.os.Handler')
        .implementation = function (account, authTokenType, bundle, notify, cb, handler) {
        sendToken('getAuthToken', account, authTokenType);
        return this.getAuthToken(account, authTokenType, bundle, notify, cb, handler);
      };
    } catch (e) {}
    try {
      // Deprecated since API 15, but old libraries still call it directly.
      AM.getAuthToken.overload('android.accounts.Account',
                               'java.lang.String',
                               'boolean',
                               'android.accounts.AccountManagerCallback',
                               'android.os.Handler')
        .implementation = function (account, authTokenType, notify, cb, handler) {
        sendToken('getAuthToken', account, authTokenType);
        return this.getAuthToken(account, authTokenType, notify, cb, handler);
      };
    } catch (e) {}
    try {
      AM.blockingGetAuthToken.overload('android.accounts.Account', 'java.lang.String', 'boolean')
        .implementation = function (account, authTokenType, notify) {
        sendToken('blockingGetAuthToken', account, authTokenType);
        return this.blockingGetAuthToken(account, authTokenType, notify);
      };
    } catch (e) {}
  });

  // ---------------- installed-app enumeration -------------------------------
  // The process's PackageManager instance is the concrete
  // ApplicationPackageManager; the interface itself cannot be hooked.
  // API 33 added the typed, long-valued flag wrappers (PackageInfoFlags /
  // ApplicationInfoFlags) next to the int forms, so an app compiled against
  // them reaches the typed overload and would otherwise pass unobserved.
  install('android.app.ApplicationPackageManager', 240, function (PM) {
    try {
      PM.getInstalledPackages.overload('int').implementation = function (flags) {
        var self = this, rv = self.getInstalledPackages(flags);
        __send('privacy', {
          event: 'installed_packages_query',
          operation: 'getInstalledPackages',
          count: __deft(function () { return rv.size(); }, -1)
        });
        return rv;
      };
    } catch (e) {}
    try {
      PM.getInstalledPackages.overload('android.content.pm.PackageManager$PackageInfoFlags')
        .implementation = function (flags) {
          var self = this, rv = self.getInstalledPackages(flags);
          __send('privacy', {
            event: 'installed_packages_query',
            operation: 'getInstalledPackages',
            count: __deft(function () { return rv.size(); }, -1)
          });
          return rv;
        };
    } catch (e) {}
    try {
      PM.getInstalledApplications.overload('int').implementation = function (flags) {
        var self = this, rv = self.getInstalledApplications(flags);
        __send('privacy', {
          event: 'installed_packages_query',
          operation: 'getInstalledApplications',
          count: __deft(function () { return rv.size(); }, -1)
        });
        return rv;
      };
    } catch (e) {}
    try {
      PM.getInstalledApplications.overload('android.content.pm.PackageManager$ApplicationInfoFlags')
        .implementation = function (flags) {
          var self = this, rv = self.getInstalledApplications(flags);
          __send('privacy', {
            event: 'installed_packages_query',
            operation: 'getInstalledApplications',
            count: __deft(function () { return rv.size(); }, -1)
          });
          return rv;
        };
    } catch (e) {}
  });

  // ---------------- device secure lock checks -------------------------------
  install('android.app.KeyguardManager', 240, function (KM) {
    ['isDeviceSecure', 'isKeyguardSecure'].forEach(function (mName) {
      var m = KM[mName];
      if (!m || !m.overloads) return;
      for (var i = 0; i < m.overloads.length; i++) {
        (function (ov) {
          ov.implementation = function () {
            var self = this, isSecure = ov.apply(self, arguments);
            __send('privacy', {
              event: 'device_lock_check',
              cls: 'android.app.KeyguardManager',
              method: mName,
              secure: !!isSecure
            });
            return isSecure;
          };
        })(m.overloads[i]);
      }
    });
  }, true);
});
