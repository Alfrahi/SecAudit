/* 02_network_ios.js - NSURLSession / NSURLConnection / Network.framework endpoint telemetry.
 *
 * Every event carries a lifecycle phase so downstream classification can keep
 * the claim in step with what was actually observed:
 *   constructed - a URL/request/endpoint was built (intent, never transmission)
 *   attempt     - a task was resumed or a synchronous/asynchronous send started
 *   outcome     - a completion handler ran or a synchronous call returned
 */
__register(function () {
  var _hookedAddrs = {};
  var _MAX_WRAPPED_BLOCKS = 512;
  var _wrappedBlockMap = {};
  var _wrappedBlockOrder = [];

  function _blockInvokeSig(blk, fn) {
    var invSig = __safe(function () {
      if (!blk || !blk.handle || typeof blk.handle.add !== 'function') return '';
      var offset = (typeof Process !== 'undefined' && Process.pointerSize === 4) ? 12 : 16;
      var p = blk.handle.add(offset).readPointer();
      if (!p || (p.isNull && p.isNull())) return '';
      if (typeof p.strip === 'function') p = p.strip();
      return 'inv:' + String(p);
    }, '') || '';
    if (invSig) return invSig;
    var fnSig = __safe(function () { return String(fn); }, '') || '';
    return fnSig ? ('fn:' + fnSig) : '';
  }

  function _isBlockAlreadyWrapped(k, blk, origFn) {
    if (!k || !Object.prototype.hasOwnProperty.call(_wrappedBlockMap, k)) return false;
    var origSig = _blockInvokeSig(blk, origFn);
    if (!origSig) return false;
    return _wrappedBlockMap[k] === origSig;
  }

  function _recordWrappedBlock(k, blk, wrappedFn) {
    if (!k) return;
    var sig = _blockInvokeSig(blk, wrappedFn);
    if (!sig) return;
    if (!Object.prototype.hasOwnProperty.call(_wrappedBlockMap, k)) {
      _wrappedBlockOrder.push(k);
    }
    _wrappedBlockMap[k] = sig;
    while (_wrappedBlockOrder.length > _MAX_WRAPPED_BLOCKS) {
      delete _wrappedBlockMap[_wrappedBlockOrder.shift()];
    }
  }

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

  function _isNullPtr(p) {
    return !p || (p.isNull && p.isNull());
  }

  function _emitUrlStr(evName, urlStr, phase, extra) {
    if (!urlStr || urlStr.indexOf('://') === -1) return;
    var host = __extractHost(urlStr);
    var low = String(urlStr).toLowerCase();
    var payload = {
      event: evName,
      phase: phase || 'constructed',
      url: __clip(__stripQuery(urlStr), 220),
      host: __clip(host, 120),
      host_class: __hostClass(host),
      cleartext: (low.indexOf('http://') === 0 || low.indexOf('ws://') === 0)
    };
    if (extra) {
      for (var k in extra) {
        if (Object.prototype.hasOwnProperty.call(extra, k)) payload[k] = extra[k];
      }
    }
    __send('ios_network', payload);
  }

  function _emitRequestObj(evName, reqObj, phase, extra) {
    var urlStr = __safe(function () {
      if (!reqObj) return '';
      if (reqObj.URL && reqObj.URL()) return String(reqObj.URL().absoluteString());
      return '';
    }) || '';
    _emitUrlStr(evName, urlStr, phase, extra);
  }

  function _emitNSURLObj(evName, urlObj, phase, extra) {
    var urlStr = __safe(function () {
      return urlObj && urlObj.absoluteString ? String(urlObj.absoluteString()) : '';
    }) || '';
    _emitUrlStr(evName, urlStr, phase, extra);
  }

  // Read statusCode/URL off an NSURLResponse; absent on non-HTTP responses.
  function _responseMeta(respObj) {
    return __safe(function () {
      if (!respObj) return null;
      var out = {};
      if (respObj.statusCode) {
        var sc = respObj.statusCode();
        if (sc !== null && sc !== undefined) out.status_code = sc;
      }
      if (respObj.URL && respObj.URL()) {
        var u = String(respObj.URL().absoluteString());
        if (u) out.url = __clip(__stripQuery(u), 220);
      }
      return out;
    }) || null;
  }

  function _emitOutcome(evName, reqUrl, respObj, errObj) {
    var meta = _responseMeta(respObj) || {};
    var failed = !_isNullPtr(errObj);
    if (failed) {
      var code = __safe(function () {
        var e = new ObjC.Object(errObj);
        return (e.code !== undefined && e.code !== null) ? e.code() : null;
      });
      if (code !== null && code !== undefined) meta.error_code = code;
    }
    if (!meta.url && reqUrl) meta.url = __clip(__stripQuery(reqUrl), 220);
    var host = __extractHost(meta.url || reqUrl || '');
    _emitUrlStr(evName, meta.url || reqUrl || '', 'outcome', {
      error: failed,
      status_code: (meta.status_code !== undefined ? meta.status_code : null),
      error_code: (meta.error_code !== undefined ? meta.error_code : null),
      host: __clip(host, 120),
      host_class: __hostClass(host)
    });
  }

  // Wrap a (data, response, error) completion handler so the wire outcome is
  // observable without reading response/error payload bytes.
  function _wrapCompletion(handlerPtr, evName, reqUrl) {
    if (_isNullPtr(handlerPtr) || typeof ObjC === 'undefined' || typeof ObjC.Block !== 'function') return;
    __safe(function () {
      var blk = new ObjC.Block(handlerPtr);
      var blkKey = _addrKey(handlerPtr);
      // Fast-path check on the native invoke pointer before invoking Frida's
      // implementation getter (which allocates a NativeFunction + eval closure).
      var preInv = _blockInvokeSig(blk, null);
      if (preInv.indexOf('inv:') === 0 && blkKey &&
          Object.prototype.hasOwnProperty.call(_wrappedBlockMap, blkKey) &&
          _wrappedBlockMap[blkKey] === preInv) {
        return;
      }
      var orig = blk.implementation;
      if (!orig || blk.__secAuditWrapped) return;
      if (_isBlockAlreadyWrapped(blkKey, blk, orig)) return;
      var wrapped = function (data, response, error) {
        __safe(function () {
          _emitOutcome(evName + '.complete', reqUrl, _isNullPtr(response) ? null : new ObjC.Object(response), error);
        });
        return orig(data, response, error);
      };
      blk.implementation = wrapped;
      blk.__secAuditWrapped = true;
      _recordWrappedBlock(blkKey, blk, wrapped);
    });
  }

  __install('NSURLSession', function (Cls) {
    // Task constructors: request built, not yet sent.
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
              var reqObj = new ObjC.Object(args[2]);
              _emitRequestObj(ev, reqObj, 'constructed');
              if (sel.indexOf('completionHandler:') !== -1) {
                // uploadTaskWithRequest:fromData:completionHandler: carries the
                // body-data argument between request and handler.
                var handlerIdx = (sel === '- uploadTaskWithRequest:fromData:completionHandler:') ? 4 : 3;
                _wrapCompletion(args[handlerIdx], ev, __safe(function () {
                  return (reqObj && reqObj.URL && reqObj.URL()) ? String(reqObj.URL().absoluteString()) : '';
                }) || '');
              }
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
              var urlObj = new ObjC.Object(args[2]);
              _emitNSURLObj(ev, urlObj, 'constructed');
              if (sel.indexOf('completionHandler:') !== -1) {
                _wrapCompletion(args[3], ev, __safe(function () {
                  return (urlObj && urlObj.absoluteString) ? String(urlObj.absoluteString()) : '';
                }) || '');
              }
            }
          });
        }
      })(urlMethods[j][0], urlMethods[j][1]);
    }
  }, true);

  // Task resume: the point a constructed request becomes a send attempt.
  // The class cluster's concrete task classes override resume, so hook the
  // base implementation and any concrete override that exists.
  var resumeClasses = ['NSURLSessionTask', '__NSCFLocalSessionTask', '__NSCFURLSessionTask'];
  for (var rc = 0; rc < resumeClasses.length; rc++) {
    (function (clsName) {
      __install(clsName, function (Cls) {
        var m = Cls['- resume'];
        if (!m || !m.implementation) return;
        _attachOnce(m.implementation, {
          onEnter: function (args) {
            var task = new ObjC.Object(args[0]);
            var req = __safe(function () {
              var cur = task.currentRequest ? task.currentRequest() : null;
              if (cur && cur.URL && cur.URL()) return cur;
              return task.originalRequest ? task.originalRequest() : null;
            }) || null;
            var urlStr = __safe(function () {
              return (req && req.URL && req.URL()) ? String(req.URL().absoluteString()) : '';
            }) || '';
            if (!urlStr) return;
            _emitUrlStr('NSURLSession.task.resume', urlStr, 'attempt');
          }
        });
      }, true);
    })(resumeClasses[rc]);
  }

  __install('NSURLConnection', function (Cls) {
    // Synchronous send: attempt on entry, wire outcome on return.
    var sync = Cls['+ sendSynchronousRequest:returningResponse:error:'];
    if (sync && sync.implementation) {
      _attachOnce(sync.implementation, {
        onEnter: function (args) {
          var reqObj = new ObjC.Object(args[2]);
          this._reqUrl = __safe(function () {
            return (reqObj && reqObj.URL && reqObj.URL()) ? String(reqObj.URL().absoluteString()) : '';
          }) || '';
          this._respPtr = args[3];
          this._errPtr = args[4];
          _emitRequestObj('NSURLConnection.sendSynchronousRequest', reqObj, 'attempt');
        },
        onLeave: function (retval) {
          var self = this;
          var respObj = null;
          __safe(function () {
            // __safe() drops `this`, so keep the context captured above.
            if (self && self._respPtr && !self._respPtr.isNull()) {
              var p = self._respPtr.readPointer();
              if (p && !p.isNull()) respObj = new ObjC.Object(p);
            }
          });
          var errObj = (this && this._errPtr && !this._errPtr.isNull())
            ? __safe(function () { return self._errPtr.readPointer(); })
            : null;
          _emitOutcome('NSURLConnection.sendSynchronousRequest.complete', this._reqUrl, respObj, errObj);
        }
      });
    }

    var async = Cls['+ sendAsynchronousRequest:queue:completionHandler:'];
    if (async && async.implementation) {
      _attachOnce(async.implementation, {
        onEnter: function (args) {
          var reqObj = new ObjC.Object(args[2]);
          _emitRequestObj('NSURLConnection.sendAsynchronousRequest', reqObj, 'attempt');
          _wrapCompletion(args[4], 'NSURLConnection.sendAsynchronousRequest', __safe(function () {
            return (reqObj && reqObj.URL && reqObj.URL()) ? String(reqObj.URL().absoluteString()) : '';
          }) || '');
        }
      });
    }

    var connMethods = [
      ['- initWithRequest:delegate:', 'NSURLConnection.initWithRequest', true],
      ['- initWithRequest:delegate:startImmediately:', 'NSURLConnection.initWithRequest', false]
    ];
    for (var i = 0; i < connMethods.length; i++) {
      (function (sel, ev, startsImmediately) {
        var m = Cls[sel];
        if (m && m.implementation) {
          _attachOnce(m.implementation, {
            onEnter: function (args) {
              // startImmediately:NO builds the connection without loading;
              // every other form starts loading on init.
              var phase = 'constructed';
              if (startsImmediately || (args[4] && args[4].toInt32 && args[4].toInt32() !== 0)) {
                phase = 'attempt';
              }
              _emitRequestObj(ev, new ObjC.Object(args[2]), phase);
            }
          });
        }
      })(connMethods[i][0], connMethods[i][1], connMethods[i][2]);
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
              _emitNSURLObj(ev, new ObjC.Object(args[2]), 'constructed');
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
          _emitNSURLObj('NSMutableURLRequest.setURL', new ObjC.Object(args[2]), 'constructed');
        }
      });
    }
  }, true);

  /* C-level CFNetwork & Network.framework endpoints (construction only) */
  if (typeof Module !== 'undefined' && Module.findExportByName) {
    var cfHttpReq = __safe(function () { return Module.findExportByName('CFNetwork', 'CFHTTPMessageCreateRequest'); });
    if (cfHttpReq) {
      _attachOnce(cfHttpReq, {
        onEnter: function (args) {
          if (args[2] && !(args[2].isNull && args[2].isNull()) && typeof ObjC !== 'undefined') {
            _emitNSURLObj('CFHTTPMessageCreateRequest', new ObjC.Object(args[2]), 'constructed');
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
            _emitUrlStr('nw_endpoint_create_url', u, 'constructed');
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
          // No scheme metadata at this level: port 80 is a cleartext hint
          // recorded on the constructed event, never proof of HTTP by itself.
          __send('ios_network', {
            event: 'nw_endpoint_create_host',
            phase: 'constructed',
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
