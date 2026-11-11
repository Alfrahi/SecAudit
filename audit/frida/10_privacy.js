/* 10_privacy.js - privacy/auth surface: clipboard reads, biometric gates,
 * AccountManager tokens and installed-app enumeration.
 *
 * Observation only: every value that could itself be a secret is reported as
 * a flag or a type name, never its content (same policy as 08_logs.js).
 */
__register(function () {
  // ---------------- clipboard reads (write side is IPC-CLIPBOARD-LEAK) ------
  try {
    var CB = Java.use('android.content.ClipboardManager');
    CB.getPrimaryClip.implementation = function () {
      var n = __safe(function () {
        var c = this.getPrimaryClip();
        return c ? c.getItemCount() : 0;
      }, 0);
      var label = __safe(function () {
        var c = this.getPrimaryClip();
        return c ? String(c.getDescription().getLabel()) : '';
      }, '');
      __send('privacy', {
        event: 'clipboard_read',
        items: n,
        label: __clip(label, 40),
        sensitive: SENSITIVE.test(label)
      });
      return this.getPrimaryClip();
    };
  } catch (e) {}
  try {
    var CB2 = Java.use('android.content.ClipboardManager');
    CB2.getText.implementation = function () {
      var t = __safe(function () { return String(this.getText()); }, '');
      __send('privacy', {
        event: 'clipboard_read',
        items: 1,
        len: t.length,
        // report the flag, never the value
        sensitive: SENSITIVE.test(t)
      });
      return this.getText();
    };
  } catch (e) {}

  // ---------------- biometric gates -----------------------------------------
  // Both overloads: a crypto-bound call keeps the authentication bound to a
  // keystore key, an uncrypto-bound one only proves user presence.
  function hookBiometric(className, withCrypto) {
    try {
      var BP = Java.use(className);
      if (withCrypto) {
        BP.authenticate.overload('android.hardware.biometrics.BiometricPrompt$CryptoObject',
                                 'android.os.CancellationSignal',
                                 'java.util.concurrent.Executor',
                                 'android.hardware.biometrics.BiometricPrompt$AuthenticationCallback')
          .implementation = function (crypto, signal, executor, callback) {
          __send('privacy', {
            event: 'biometric_authenticate',
            cls: className,
            crypto_object: !!crypto,
            auth_type: withCrypto ? 'biometric_only_or_credential' : 'biometric_only'
          });
          return this.authenticate(crypto, signal, executor, callback);
        };
      } else {
        BP.authenticate.overload('android.os.CancellationSignal',
                                 'java.util.concurrent.Executor',
                                 'android.hardware.biometrics.BiometricPrompt$AuthenticationCallback')
          .implementation = function (signal, executor, callback) {
          __send('privacy', {
            event: 'biometric_authenticate',
            cls: className,
            crypto_object: false,
            auth_type: 'biometric_only'
          });
          return this.authenticate(signal, executor, callback);
        };
      }
    } catch (e) {}
  }

  hookBiometric('android.biometric.BiometricPrompt', false);
  hookBiometric('android.hardware.biometrics.BiometricPrompt', true);
  hookBiometric('android.hardware.biometrics.BiometricPrompt', false);

  // Legacy fingerprint API (API 23-27 devices).
  try {
    var FM = Java.use('android.hardware.fingerprint.FingerprintManager');
    FM.authenticate.overload('android.hardware.fingerprint.FingerprintManager$CryptoObject',
                             'android.os.CancellationSignal',
                             'android.hardware.fingerprint.FingerprintManager$AuthenticationCallback')
      .implementation = function (crypto, signal, callback) {
      __send('privacy', {
        event: 'biometric_authenticate',
        cls: 'android.hardware.fingerprint.FingerprintManager',
        crypto_object: !!crypto,
        legacy: true,
        auth_type: !!crypto ? 'crypto_bound' : 'presence_only'
      });
      return this.authenticate(crypto, signal, callback);
    };
  } catch (e) {}

  // ---------------- AccountManager tokens -----------------------------------
  try {
    var AM = Java.use('android.accounts.AccountManager');
    AM.getAuthToken.overload('android.accounts.Account',
                             'java.lang.String',
                             'android.os.Bundle',
                             'android.app.Activity',
                             'android.accounts.AccountManagerCallback',
                             'android.os.Handler')
      .implementation = function (account, authTokenType, bundle, activity, cb, handler) {
      __send('privacy', {
        event: 'account_token',
        operation: 'getAuthToken',
        account_type: __safe(function () { return String(account.type); }, ''),
        token_type: __clip(authTokenType, 60)
      });
      return this.getAuthToken(account, authTokenType, bundle, activity, cb, handler);
    };
    AM.blockingGetAuthToken.overload('android.accounts.Account', 'java.lang.String', 'boolean')
      .implementation = function (account, authTokenType, notify) {
      __send('privacy', {
        event: 'account_token',
        operation: 'blockingGetAuthToken',
        account_type: __safe(function () { return String(account.type); }, ''),
        token_type: __clip(authTokenType, 60)
      });
      return this.blockingGetAuthToken(account, authTokenType, notify);
    };
  } catch (e) {}

  // ---------------- installed-app enumeration -------------------------------
  try {
    var PM = Java.use('android.app.ApplicationPackageManager');
    PM.getInstalledPackages.overload('int').implementation = function (flags) {
      var n = __safe(function () { return this.getInstalledPackages(flags).size(); }, -1);
      __send('privacy', { event: 'installed_packages_query', operation: 'getInstalledPackages', count: n });
      return this.getInstalledPackages(flags);
    };
    PM.getInstalledApplications.overload('int').implementation = function (flags) {
      var n = __safe(function () { return this.getInstalledApplications(flags).size(); }, -1);
      __send('privacy', { event: 'installed_packages_query', operation: 'getInstalledApplications', count: n });
      return this.getInstalledApplications(flags);
    };
  } catch (e) {}
  try {
    var PM2 = Java.use('android.content.pm.PackageManager');
    PM2.queryIntentActivities.overload('android.content.Intent', 'int')
      .implementation = function (intent, flags) {
      var n = __safe(function () { return this.queryIntentActivities(intent, flags).size(); }, -1);
      __send('privacy', { event: 'installed_packages_query', operation: 'queryIntentActivities', count: n });
      return this.queryIntentActivities(intent, flags);
    };
  } catch (e) {}
});
