/* 02_network_ios.js - NSURLSession / NSURLConnection cleartext & endpoint telemetry. */
__register(function () {
  function _emitUrl(evName, reqObj) {
    var urlStr = __safe(function () {
      if (!reqObj) return '';
      if (reqObj.URL && reqObj.URL()) return String(reqObj.URL().absoluteString());
      return '';
    }) || '';
    if (!urlStr || urlStr.indexOf('://') === -1) return;
    var host = __extractHost(urlStr);
    __send('ios_network', {
      event: evName,
      url: __clip(__stripQuery(urlStr), 220),
      host: __clip(host, 120),
      host_class: __hostClass(host),
      cleartext: urlStr.toLowerCase().indexOf('http://') === 0
    });
  }

  __install('NSURLSession', function (Cls) {
    var m1 = Cls['- dataTaskWithRequest:completionHandler:'];
    if (m1) {
      Interceptor.attach(m1.implementation, {
        onEnter: function (args) {
          _emitUrl('NSURLSession.dataTaskWithRequest', new ObjC.Object(args[2]));
        }
      });
    }
    var m2 = Cls['- downloadTaskWithRequest:'];
    if (m2) {
      Interceptor.attach(m2.implementation, {
        onEnter: function (args) {
          _emitUrl('NSURLSession.downloadTaskWithRequest', new ObjC.Object(args[2]));
        }
      });
    }
  }, true);

  __install('NSMutableURLRequest', function (Cls) {
    var m = Cls['- setURL:'];
    if (m) {
      Interceptor.attach(m.implementation, {
        onEnter: function (args) {
          var urlObj = new ObjC.Object(args[2]);
          var urlStr = __safe(function () { return String(urlObj.absoluteString()); }) || '';
          if (!urlStr) return;
          var host = __extractHost(urlStr);
          __send('ios_network', {
            event: 'NSMutableURLRequest.setURL',
            url: __clip(__stripQuery(urlStr), 220),
            host: __clip(host, 120),
            host_class: __hostClass(host),
            cleartext: urlStr.toLowerCase().indexOf('http://') === 0
          });
        }
      });
    }
  }, true);
});
