/* 06_webview.js - WebView configuration and loaded origins.
 *
 * WebView classes are loaded when the app first creates its WebView, which
 * is usually *after* our installer runs, so each class hook goes through
 * the retrying __install() from _util.js: a bare Java.use() here
 * silently observed nothing on exactly the apps that matter most.
 */
__register(function () {
  __install('android.webkit.WebView', 240, function (WV) {
    WV.loadUrl.overload('java.lang.String').implementation = function (u) {
      var cleanUrl = __stripQuery(u);
      var host = __extractHost(cleanUrl);
      __send('webview', {
        event: 'WebView.loadUrl',
        url: __clip(cleanUrl, 240),
        host: host,
        host_class: __hostClass(host),
        cleartext: /^http:/.test(String(cleanUrl)),
        file_url: /^file:/.test(String(cleanUrl))
      });
      return this.loadUrl(u);
    };
  });

  __install('android.webkit.WebSettings', 240, function (WS) {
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
  });

  __install('android.webkit.WebView', 240, function (WJA) {
    WJA.addJavascriptInterface.implementation = function (obj, name) {
      __send('webview', { event: 'addJavascriptInterface', bridge: name,
        class: __safe(function () { return obj.getClass().getName(); }, '') });
      return this.addJavascriptInterface(obj, name);
    };
  });

  __install('android.webkit.WebViewClient', 240, function (SUR) {
    SUR.shouldOverrideUrlLoading.overload('android.webkit.WebView', 'android.webkit.WebResourceRequest')
      .implementation = function (v, req) {
        var rawUrl = __safe(function () { return String(req.getUrl()); }) || '';
        var cleanUrl = __stripQuery(rawUrl);
        var host = __extractHost(cleanUrl);
        __send('webview', {
          event: 'shouldOverrideUrlLoading',
          url: __clip(cleanUrl, 240),
          host: host,
          host_class: __hostClass(host)
        });
        return this.shouldOverrideUrlLoading(v, req);
      };
  });
});
