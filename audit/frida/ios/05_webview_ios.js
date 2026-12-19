/* 05_webview_ios.js - WKWebView / WKUserContentController / UIWebView runtime hooks. */
__register(function () {
  function _emitLoadRequest(clsName, evName, reqObj) {
    var urlStr = __safe(function () {
      if (!reqObj) return '';
      if (reqObj.URL && reqObj.URL()) return String(reqObj.URL().absoluteString());
      return '';
    }) || '';
    var host = __extractHost(urlStr);
    var low = String(urlStr).toLowerCase();
    __send('ios_webview', {
      cls: clsName,
      event: evName,
      url: __clip(__stripQuery(urlStr), 220),
      host: __clip(host, 120),
      host_class: __hostClass(host),
      cleartext: (low.indexOf('http://') === 0 || low.indexOf('ws://') === 0)
    });
  }

  __install('WKWebView', function (Cls) {
    var m = Cls['- loadRequest:'];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter: function (args) {
        _emitLoadRequest('WKWebView', 'loadRequest', new ObjC.Object(args[2]));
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
        _emitLoadRequest('UIWebView', 'loadRequest', new ObjC.Object(args[2]));
      }
    });
  }, true);
});
