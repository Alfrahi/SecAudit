/* 02_network_ios.js - NSURLSession / NSURLConnection / Network.framework endpoint telemetry. */
__register(function () {
  var _hookedAddrs = {};

  function _addrKey(p) {
    if (!p) return '';
    if (p.sym) return 'sym:' + String(p.sym);
    var s = __safe(function () { return p.toString(); });
    if (s && s !== '[object Object]') return s;
    if (p._v !== undefined) return 'v:' + String(p._v);
    return '';
  }

  function _attachOnce(addr, handlers) {
    if (!addr || (addr.isNull && addr.isNull())) return;
    var k = _addrKey(addr);
    if (k && _hookedAddrs[k]) return;
    if (k) _hookedAddrs[k] = true;
    Interceptor.attach(addr, handlers);
  }

  function _emitUrlStr(evName, urlStr) {
    if (!urlStr || urlStr.indexOf('://') === -1) return;
    var host = __extractHost(urlStr);
    var low = String(urlStr).toLowerCase();
    __send('ios_network', {
      event: evName,
      url: __clip(__stripQuery(urlStr), 220),
      host: __clip(host, 120),
      host_class: __hostClass(host),
      cleartext: (low.indexOf('http://') === 0 || low.indexOf('ws://') === 0)
    });
  }

  function _emitRequestObj(evName, reqObj) {
    var urlStr = __safe(function () {
      if (!reqObj) return '';
      if (reqObj.URL && reqObj.URL()) return String(reqObj.URL().absoluteString());
      return '';
    }) || '';
    _emitUrlStr(evName, urlStr);
  }

  function _emitNSURLObj(evName, urlObj) {
    var urlStr = __safe(function () {
      return urlObj && urlObj.absoluteString ? String(urlObj.absoluteString()) : '';
    }) || '';
    _emitUrlStr(evName, urlStr);
  }

  __install('NSURLSession', function (Cls) {
    var reqMethods = [
      ['- dataTaskWithRequest:completionHandler:', 'NSURLSession.dataTaskWithRequest'],
      ['- dataTaskWithRequest:', 'NSURLSession.dataTaskWithRequest'],
      ['- downloadTaskWithRequest:', 'NSURLSession.downloadTaskWithRequest'],
      ['- uploadTaskWithRequest:fromData:', 'NSURLSession.uploadTaskWithRequest'],
      ['- uploadTaskWithRequest:fromData:completionHandler:', 'NSURLSession.uploadTaskWithRequest'],
      ['- uploadTaskWithRequest:fromFile:', 'NSURLSession.uploadTaskWithRequest'],
      ['- webSocketTaskWithRequest:', 'NSURLSession.webSocketTaskWithRequest']
    ];
    for (var i = 0; i < reqMethods.length; i++) {
      (function (sel, ev) {
        var m = Cls[sel];
        if (m && m.implementation) {
          _attachOnce(m.implementation, {
            onEnter: function (args) {
              _emitRequestObj(ev, new ObjC.Object(args[2]));
            }
          });
        }
      })(reqMethods[i][0], reqMethods[i][1]);
    }

    var urlMethods = [
      ['- dataTaskWithURL:', 'NSURLSession.dataTaskWithURL'],
      ['- dataTaskWithURL:completionHandler:', 'NSURLSession.dataTaskWithURL'],
      ['- downloadTaskWithURL:', 'NSURLSession.downloadTaskWithURL'],
      ['- downloadTaskWithURL:completionHandler:', 'NSURLSession.downloadTaskWithURL'],
      ['- webSocketTaskWithURL:', 'NSURLSession.webSocketTaskWithURL'],
      ['- webSocketTaskWithURL:protocols:', 'NSURLSession.webSocketTaskWithURL']
    ];
    for (var j = 0; j < urlMethods.length; j++) {
      (function (sel, ev) {
        var m = Cls[sel];
        if (m && m.implementation) {
          _attachOnce(m.implementation, {
            onEnter: function (args) {
              _emitNSURLObj(ev, new ObjC.Object(args[2]));
            }
          });
        }
      })(urlMethods[j][0], urlMethods[j][1]);
    }
  }, true);

  __install('NSURLConnection', function (Cls) {
    var connMethods = [
      ['+ sendSynchronousRequest:returningResponse:error:', 'NSURLConnection.sendSynchronousRequest'],
      ['+ sendAsynchronousRequest:queue:completionHandler:', 'NSURLConnection.sendAsynchronousRequest'],
      ['- initWithRequest:delegate:', 'NSURLConnection.initWithRequest'],
      ['- initWithRequest:delegate:startImmediately:', 'NSURLConnection.initWithRequest']
    ];
    for (var i = 0; i < connMethods.length; i++) {
      (function (sel, ev) {
        var m = Cls[sel];
        if (m && m.implementation) {
          _attachOnce(m.implementation, {
            onEnter: function (args) {
              _emitRequestObj(ev, new ObjC.Object(args[2]));
            }
          });
        }
      })(connMethods[i][0], connMethods[i][1]);
    }
  }, true);

  __install('NSURLRequest', function (Cls) {
    var reqSels = [
      ['+ requestWithURL:', 'NSURLRequest.requestWithURL'],
      ['- initWithURL:', 'NSURLRequest.initWithURL']
    ];
    for (var i = 0; i < reqSels.length; i++) {
      (function (sel, ev) {
        var m = Cls[sel];
        if (m && m.implementation) {
          _attachOnce(m.implementation, {
            onEnter: function (args) {
              _emitNSURLObj(ev, new ObjC.Object(args[2]));
            }
          });
        }
      })(reqSels[i][0], reqSels[i][1]);
    }
  }, true);

  __install('NSMutableURLRequest', function (Cls) {
    var m = Cls['- setURL:'];
    if (m && m.implementation) {
      _attachOnce(m.implementation, {
        onEnter: function (args) {
          _emitNSURLObj('NSMutableURLRequest.setURL', new ObjC.Object(args[2]));
        }
      });
    }
  }, true);

  /* C-level CFNetwork & Network.framework endpoints */
  if (typeof Module !== 'undefined' && Module.findExportByName) {
    var cfHttpReq = __safe(function () { return Module.findExportByName('CFNetwork', 'CFHTTPMessageCreateRequest'); });
    if (cfHttpReq) {
      _attachOnce(cfHttpReq, {
        onEnter: function (args) {
          if (args[2] && !(args[2].isNull && args[2].isNull()) && typeof ObjC !== 'undefined') {
            _emitNSURLObj('CFHTTPMessageCreateRequest', new ObjC.Object(args[2]));
          }
        }
      });
    }

    var nwUrlFn = __safe(function () { return Module.findExportByName('Network', 'nw_endpoint_create_url'); }) ||
                  __safe(function () { return Module.findExportByName('libnetwork.dylib', 'nw_endpoint_create_url'); });
    if (nwUrlFn) {
      _attachOnce(nwUrlFn, {
        onEnter: function (args) {
          if (args[0] && !(args[0].isNull && args[0].isNull()) && typeof Memory !== 'undefined' && Memory.readUtf8String) {
            var u = __safe(function () { return Memory.readUtf8String(args[0]); }) || '';
            _emitUrlStr('nw_endpoint_create_url', u);
          }
        }
      });
    }

    var nwHostFn = __safe(function () { return Module.findExportByName('Network', 'nw_endpoint_create_host'); }) ||
                   __safe(function () { return Module.findExportByName('libnetwork.dylib', 'nw_endpoint_create_host'); });
    if (nwHostFn) {
      _attachOnce(nwHostFn, {
        onEnter: function (args) {
          if (typeof Memory === 'undefined' || !Memory.readUtf8String) return;
          var host = (args[0] && !(args[0].isNull && args[0].isNull()))
            ? (__safe(function () { return Memory.readUtf8String(args[0]); }) || '')
            : '';
          var port = (args[1] && !(args[1].isNull && args[1].isNull()))
            ? (__safe(function () { return Memory.readUtf8String(args[1]); }) || '')
            : '';
          if (!host) return;
          // nw_endpoint_create_host omits scheme metadata; flag only unambiguous port 80 as cleartext
          __send('ios_network', {
            event: 'nw_endpoint_create_host',
            url: '',
            host: __clip(host, 120),
            port: __clip(port, 16),
            host_class: __hostClass(host),
            cleartext: String(port) === '80'
          });
        }
      });
    }
  }
});
