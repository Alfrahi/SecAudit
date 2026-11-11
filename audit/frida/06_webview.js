/* 06_webview.js - WebView configuration and loaded origins. */
__register(function () {
  try {
    var WV = Java.use('android.webkit.WebView');
    WV.loadUrl.overload('java.lang.String').implementation = function (u) {
      __send('webview', { event: 'WebView.loadUrl', url: __clip(u, 240),
        cleartext: /^http:/.test(String(u)),
        file_url: /^file:/.test(String(u)) });
      return this.loadUrl(u);
    };
  } catch (e) {}

  try {
    var WS = Java.use('android.webkit.WebSettings');
    var js = WS.setJavaScriptEnabled;
    WS.setJavaScriptEnabled.implementation = function (b) {
      __send('webview', { event: 'WebSettings.setJavaScriptEnabled', value: !!b });
      return js.call(this, b);
    };
    var fam = WS.setAllowFileAccessFromFileURLs;
    WS.setAllowFileAccessFromFileURLs.implementation = function (b) {
      __send('webview', { event: 'setAllowFileAccessFromFileURLs', value: !!b });
      return fam.call(this, b);
    };
    var uam = WS.setAllowUniversalAccessFromFileURLs;
    WS.setAllowUniversalAccessFromFileURLs.implementation = function (b) {
      __send('webview', { event: 'setAllowUniversalAccessFromFileURLs', value: !!b });
      return uam.call(this, b);
    };
    var fa = WS.setAllowFileAccess;
    WS.setAllowFileAccess.implementation = function (b) {
      __send('webview', { event: 'setAllowFileAccess', value: !!b });
      return fa.call(this, b);
    };
  } catch (e) {}

  try {
    var WJA = Java.use('android.webkit.WebView');
    WJA.addJavascriptInterface.implementation = function (obj, name) {
      __send('webview', { event: 'addJavascriptInterface', bridge: name,
        class: __safe(function () { return obj.getClass().getName(); }, '') });
      return this.addJavascriptInterface(obj, name);
    };
  } catch (e) {}

  try {
    var SUR = Java.use('android.webkit.WebViewClient');
    SUR.shouldOverrideUrlLoading.overload('android.webkit.WebView', 'android.webkit.WebResourceRequest')
      .implementation = function (v, req) {
        __send('webview', {
          event: 'shouldOverrideUrlLoading',
          url: __clip(__safe(function () { return String(req.getUrl()); }, ''), 240)
        });
        return this.shouldOverrideUrlLoading(v, req);
      };
  } catch (e) {}
});
