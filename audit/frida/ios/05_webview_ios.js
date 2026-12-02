/* 05_webview_ios.js - WKWebView / WKUserContentController / UIWebView runtime hooks. */
__register(function () {
  __install('WKWebView', function (Cls) {
    var m = Cls['- loadRequest:'];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter: function (args) {
        var urlStr = __safe(function () {
          var req = new ObjC.Object(args[2]);
          return String(req.URL().absoluteString());
        }) || '';
        __send('ios_webview', {
          cls: 'WKWebView',
          event: 'loadRequest',
          url: __clip(__stripQuery(urlStr), 220)
        });
      }
    });
  }, true);

  __install('WKUserContentController', function (Cls) {
    var m = Cls['- addScriptMessageHandler:name:'];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter: function (args) {
        var handlerName = __safe(function () { return new ObjC.Object(args[3]).toString(); }) || '';
        __send('ios_webview', {
          cls: 'WKUserContentController',
          event: 'addScriptMessageHandler',
          name: __clip(handlerName, 120)
        });
      }
    });
  }, true);

  __install('UIWebView', function (Cls) {
    var m = Cls['- loadRequest:'];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter: function (args) {
        var urlStr = __safe(function () {
          var req = new ObjC.Object(args[2]);
          return String(req.URL().absoluteString());
        }) || '';
        __send('ios_webview', {
          cls: 'UIWebView',
          event: 'loadRequest',
          url: __clip(__stripQuery(urlStr), 220)
        });
      }
    });
  }, true);
});
