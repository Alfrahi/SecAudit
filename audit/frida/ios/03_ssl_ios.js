/* 03_ssl_ios.js - SecTrust, NSURLSession delegates, Network.framework & BoringSSL TLS observation + --unpin. */
__register(function () {
  var _hookedKeys = {};
  var _hookedClasses = {};
  var _MAX_WRAPPED_BLOCKS = 512;
  var _wrappedBlockMap = {};
  var _wrappedBlockOrder = [];
  var _customVerifyBypassCb = null;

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

  var _DISP_NAMES = {
    0: 'useCredential',
    1: 'performDefaultHandling',
    2: 'cancel',
    3: 'rejectProtectionSpace'
  };

  var _SYS_PREFIXES = [
    '__', '_', 'NS', 'UI', 'CF', 'OS_', 'WK', 'NW', 'CT', 'LS', 'CL', 'AV', 'CA',
    'SK', 'PK', 'CN', 'EK', 'PH', 'MP', 'CM', 'MT', 'MK', 'SL', 'GK', 'HK', 'SC',
    'BS', 'FB', 'AS', 'LA', 'AC', 'CG', 'CI', 'VN', 'Core', 'Swift'
  ];

  function _isNullPtr(p) {
    return !p || (p.isNull && p.isNull());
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
    if (_isNullPtr(addr)) return false;
    var k = _addrKey(addr);
    if (k && _hookedKeys[k]) return false;
    if (k) _hookedKeys[k] = true;
    Interceptor.attach(addr, handlers);
    return true;
  }

  function _findExport(mod, sym) {
    if (typeof Module === 'undefined' || !Module.findExportByName) return null;
    return __safe(function () { return Module.findExportByName(mod, sym); });
  }

  function _isSystemClass(name) {
    for (var i = 0; i < _SYS_PREFIXES.length; i++) {
      if (name.indexOf(_SYS_PREFIXES[i]) === 0) return true;
    }
    return false;
  }

  /* 1. Security.framework SecTrustEvaluate* hooks */
  var secEval = _findExport('Security', 'SecTrustEvaluateWithError');
  if (secEval) {
    _attachOnce(secEval, {
      onEnter: function (args) {
        this._errPtr = args[1];
      },
      onLeave: function (retval) {
        var opts = __opts() || {};
        if (opts.unpin) {
          var errPtr = this._errPtr;
          if (errPtr && !(errPtr.isNull && errPtr.isNull()) && typeof Memory !== 'undefined' && Memory.writePointer) {
            __safe(function () { Memory.writePointer(errPtr, ptr(0)); });
          }
          retval.replace(ptr(1));
          __send('ios_ssl', { event: 'SecTrustEvaluateWithError.unpin', trusted: true, outcome: 'bypassed' });
          return;
        }
        var ok = Boolean(retval && retval.toInt32 && retval.toInt32() !== 0);
        __send('ios_ssl', {
          event: 'SecTrustEvaluateWithError',
          trusted: ok,
          outcome: ok ? 'accepted' : 'rejected'
        });
      }
    });
  }

  var secLegacy = _findExport('Security', 'SecTrustEvaluate');
  if (secLegacy) {
    _attachOnce(secLegacy, {
      onEnter: function (args) {
        this._resPtr = args[1];
      },
      onLeave: function (retval) {
        var opts = __opts() || {};
        if (opts.unpin) {
          var resPtr = this._resPtr;
          if (resPtr && !(resPtr.isNull && resPtr.isNull()) && typeof Memory !== 'undefined' && Memory.writeU32) {
            __safe(function () { Memory.writeU32(resPtr, 4); });
          }
          retval.replace(ptr(0));
          __send('ios_ssl', { event: 'SecTrustEvaluate.unpin', trusted: true, outcome: 'bypassed' });
          return;
        }
        var resPtr = this._resPtr;
        var resVal = (typeof Memory !== 'undefined' && Memory.readU32)
          ? __safe(function () { return Memory.readU32(resPtr); })
          : null;
        __send('ios_ssl', {
          event: 'SecTrustEvaluate',
          trusted: resVal === 1 || resVal === 4,
          outcome: (resVal === 1 || resVal === 4) ? 'accepted' : 'rejected'
        });
      }
    });
  }

  /* 2. NSURLSession / NSURLConnection authentication challenge delegate hooks */
  function _wrapChallengeCall(evBase, clsName, challengePtr, handlerPtr) {
    var ch = __safe(function () { return new ObjC.Object(challengePtr); });
    var ps = __safe(function () { return ch && ch.protectionSpace ? ch.protectionSpace() : null; });
    var host = __safe(function () { return ps && ps.host ? String(ps.host()) : ''; }) || '';
    var authMethod = __safe(function () { return ps && ps.authenticationMethod ? String(ps.authenticationMethod()) : ''; }) || '';
    var isServerTrust = !authMethod || authMethod.indexOf('ServerTrust') !== -1;

    if (!isServerTrust) return;

    if (!_isNullPtr(handlerPtr) && typeof ObjC !== 'undefined' && typeof ObjC.Block === 'function') {
      __safe(function () {
        var blk = new ObjC.Block(handlerPtr);
        var blkKey = _addrKey(handlerPtr);
        var preInv = _blockInvokeSig(blk, null);
        if (preInv.indexOf('inv:') === 0 && blkKey &&
            Object.prototype.hasOwnProperty.call(_wrappedBlockMap, blkKey) &&
            _wrappedBlockMap[blkKey] === preInv) {
          return;
        }
        var origImpl = blk.implementation;
        if (!origImpl || blk.__secAuditWrapped) return;
        if (_isBlockAlreadyWrapped(blkKey, blk, origImpl)) return;
        var wrapped = function (disposition, cred) {
          var opts = __opts() || {};
          var dispNum = (typeof disposition === 'number')
            ? disposition
            : (disposition && disposition.toInt32 ? disposition.toInt32() : Number(disposition));
          var dispName = _DISP_NAMES[dispNum] !== undefined ? _DISP_NAMES[dispNum] : String(dispNum);
          if (opts.unpin) {
            var bypassCred = cred;
            if (ps && ps.serverTrust && ObjC.classes && ObjC.classes.NSURLCredential && ObjC.classes.NSURLCredential.credentialForTrust_) {
              var st = __safe(function () { return ps.serverTrust(); });
              if (st) {
                var genCred = __safe(function () { return ObjC.classes.NSURLCredential.credentialForTrust_(st); });
                if (genCred) bypassCred = genCred;
              }
            }
            __send('ios_ssl', {
              event: evBase + '.unpin',
              cls: clsName,
              host: __clip(host, 120),
              host_class: __hostClass(host),
              auth_method: authMethod,
              orig_disposition: dispName,
              trusted: true,
              outcome: 'bypassed'
            });
            return origImpl(0, bypassCred);
          }
          __send('ios_ssl', {
            event: evBase,
            cls: clsName,
            host: __clip(host, 120),
            host_class: __hostClass(host),
            auth_method: authMethod,
            disposition: dispName,
            trusted: dispNum === 0 || dispNum === 1,
            outcome: (dispNum === 2 || dispNum === 3) ? 'rejected' : 'accepted'
          });
          return origImpl(disposition, cred);
        };
        blk.implementation = wrapped;
        blk.__secAuditWrapped = true;
        _recordWrappedBlock(blkKey, blk, wrapped);
      });
      return;
    }

    __send('ios_ssl', {
      event: evBase,
      cls: clsName,
      host: __clip(host, 120),
      host_class: __hostClass(host),
      auth_method: authMethod,
      outcome: 'observed'
    });
  }

  function _hookDelegateClass(clsName, clsObj) {
    if (!clsName || _hookedClasses[clsName]) return false;
    var Cls = clsObj || (ObjC.classes ? ObjC.classes[clsName] : null);
    if (!Cls) return false;

    var attachedAny = false;
    var selectors = [
      { sel: '- URLSession:didReceiveChallenge:completionHandler:', challengeIdx: 3, handlerIdx: 4, ev: 'URLSession.challenge' },
      { sel: '- URLSession:task:didReceiveChallenge:completionHandler:', challengeIdx: 4, handlerIdx: 5, ev: 'URLSession.challenge' },
      { sel: '- connection:willSendRequestForAuthenticationChallenge:', challengeIdx: 3, handlerIdx: -1, ev: 'NSURLConnection.challenge' }
    ];
    for (var i = 0; i < selectors.length; i++) {
      var spec = selectors[i];
      var m = Cls[spec.sel];
      if (!m || !m.implementation) continue;
      (function (sp) {
        var did = _attachOnce(m.implementation, {
          onEnter: function (args) {
            if (sp.handlerIdx === -1) {
              var ch = __safe(function () { return new ObjC.Object(args[sp.challengeIdx]); });
              var ps = __safe(function () { return ch && ch.protectionSpace ? ch.protectionSpace() : null; });
              var host = __safe(function () { return ps && ps.host ? String(ps.host()) : ''; }) || '';
              var authMethod = __safe(function () { return ps && ps.authenticationMethod ? String(ps.authenticationMethod()) : ''; }) || '';
              var isServerTrust = !authMethod || authMethod.indexOf('ServerTrust') !== -1;
              if (!isServerTrust) return;
              var opts = __opts() || {};
              var sender = __safe(function () { return ch && ch.sender ? ch.sender() : null; });
              if (opts.unpin && sender && sender.useCredential_forAuthenticationChallenge_ && ps && ps.serverTrust && ObjC.classes && ObjC.classes.NSURLCredential) {
                __safe(function () {
                  var st = ps.serverTrust();
                  var cr = st ? ObjC.classes.NSURLCredential.credentialForTrust_(st) : null;
                  if (cr) sender.useCredential_forAuthenticationChallenge_(cr, ch);
                });
                __send('ios_ssl', {
                  event: sp.ev + '.unpin',
                  cls: clsName,
                  host: __clip(host, 120),
                  host_class: __hostClass(host),
                  auth_method: authMethod,
                  trusted: true,
                  outcome: 'bypassed'
                });
              } else {
                __send('ios_ssl', {
                  event: sp.ev,
                  cls: clsName,
                  host: __clip(host, 120),
                  host_class: __hostClass(host),
                  auth_method: authMethod,
                  outcome: 'observed'
                });
              }
              return;
            }
            _wrapChallengeCall(sp.ev, clsName, args[sp.challengeIdx], args[sp.handlerIdx]);
          }
        });
        if (did) attachedAny = true;
      })(spec);
    }
    if (attachedAny) {
      _hookedClasses[clsName] = true;
    }
    return attachedAny;
  }

  __install('NSURLSession', function (Cls) {
    var ctors = [
      '+ sessionWithConfiguration:delegate:delegateQueue:',
      '+ sessionWithConfiguration:delegate:'
    ];
    for (var i = 0; i < ctors.length; i++) {
      var m = Cls[ctors[i]];
      if (!m || !m.implementation) continue;
      _attachOnce(m.implementation, {
        onEnter: function (args) {
          if (_isNullPtr(args[3])) return;
          var delObj = __safe(function () { return new ObjC.Object(args[3]); });
          if (!delObj) return;
          var delCls = __safe(function () {
            if (delObj.$className) return String(delObj.$className);
            return delObj['class'] ? String(delObj['class']()) : '';
          });
          if (delCls) _hookDelegateClass(delCls, null);
        }
      });
    }
  }, true);

  if (typeof ObjC !== 'undefined' && ObjC.available && ObjC.classes) {
    __safe(function () {
      var names = Object.keys(ObjC.classes);
      var scanned = 0;
      var hookedCount = 0;
      for (var i = 0; i < names.length && scanned < 4000 && hookedCount < 64; i++) {
        var name = names[i];
        if (!name || _isSystemClass(name)) continue;
        scanned++;
        var clsObj = ObjC.classes[name];
        if (!clsObj) continue;
        var hasChallenge = false;
        if (clsObj.$ownMethods && clsObj.$ownMethods.length !== undefined) {
          var own = clsObj.$ownMethods;
          for (var j = 0; j < own.length; j++) {
            var ms = String(own[j]);
            if (ms.indexOf('didReceiveChallenge:') !== -1 || ms.indexOf('willSendRequestForAuthenticationChallenge:') !== -1) {
              hasChallenge = true;
              break;
            }
          }
        } else {
          if (clsObj['- URLSession:didReceiveChallenge:completionHandler:'] ||
              clsObj['- URLSession:task:didReceiveChallenge:completionHandler:'] ||
              clsObj['- connection:willSendRequestForAuthenticationChallenge:']) {
            hasChallenge = true;
          }
        }
        if (hasChallenge && _hookDelegateClass(name, clsObj)) {
          hookedCount++;
        }
      }
    });
  }

  /* 3. Network.framework TLS configuration & verification hooks */
  var _TLS_VERSION_NAMES = {
    0x0300: 'SSLv3',
    0x0301: 'TLSv1.0',
    0x0302: 'TLSv1.1',
    0x0303: 'TLSv1.2',
    0x0304: 'TLSv1.3'
  };

  function _findNetExport(sym) {
    return _findExport('Security', sym) || _findExport('Network', sym) || _findExport('libnetwork.dylib', sym);
  }

  var peerAuthFn = _findNetExport('sec_protocol_options_set_peer_authentication_required');
  if (peerAuthFn) {
    _attachOnce(peerAuthFn, {
      onEnter: function (args) {
        var req = Boolean(args[1] && args[1].toInt32 && args[1].toInt32() !== 0);
        if (!req) {
          __send('ios_ssl', {
            event: 'Network.peer_auth_disabled',
            peer_auth_required: false,
            trusted: false,
            outcome: 'trust_disabled'
          });
        } else {
          __send('ios_ssl', {
            event: 'Network.peer_auth_enabled',
            peer_auth_required: true,
            trusted: true,
            outcome: 'accepted'
          });
        }
      }
    });
  }

  var minTlsFn = _findNetExport('sec_protocol_options_set_min_tls_protocol_version');
  if (minTlsFn) {
    _attachOnce(minTlsFn, {
      onEnter: function (args) {
        var ver = (args[1] && args[1].toInt32) ? args[1].toInt32() : Number(args[1]);
        var verName = _TLS_VERSION_NAMES[ver] || ('0x' + Number(ver).toString(16));
        var weak = (ver === 0x0300 || ver === 0x0301 || ver === 0x0302);
        __send('ios_ssl', {
          event: 'Network.min_tls_version',
          version: ver,
          version_name: verName,
          weak_tls: weak,
          trusted: !weak,
          outcome: weak ? 'weak_tls' : 'accepted'
        });
      }
    });
  }

  var setVerifyBlkFn = _findNetExport('sec_protocol_options_set_verify_block');
  if (setVerifyBlkFn) {
    _attachOnce(setVerifyBlkFn, {
      onEnter: function (args) {
        var opts = __opts() || {};
        if (!opts.unpin) {
          __send('ios_ssl', {
            event: 'Network.verify_block',
            outcome: 'custom_verifier'
          });
          return;
        }
        var blkPtr = args[1];
        if (!_isNullPtr(blkPtr) && typeof ObjC !== 'undefined' && typeof ObjC.Block === 'function') {
          __safe(function () {
            var vBlk = new ObjC.Block(blkPtr);
            var blkKey = _addrKey(blkPtr);
            var preInv = _blockInvokeSig(vBlk, null);
            if (preInv.indexOf('inv:') === 0 && blkKey &&
                Object.prototype.hasOwnProperty.call(_wrappedBlockMap, blkKey) &&
                _wrappedBlockMap[blkKey] === preInv) {
              return;
            }
            var origVerify = vBlk.implementation;
            if (!origVerify || vBlk.__secAuditWrapped) return;
            if (_isBlockAlreadyWrapped(blkKey, vBlk, origVerify)) return;
            var wrapped = function (meta, trust, completePtr) {
              var curOpts = __opts() || {};
              if (curOpts.unpin && !_isNullPtr(completePtr)) {
                var cBlk = new ObjC.Block(completePtr);
                if (cBlk && cBlk.implementation) {
                  __send('ios_ssl', {
                    event: 'Network.verify_block.unpin',
                    trusted: true,
                    outcome: 'bypassed'
                  });
                  return cBlk.implementation(1);
                }
              }
              return origVerify(meta, trust, completePtr);
            };
            vBlk.implementation = wrapped;
            vBlk.__secAuditWrapped = true;
            _recordWrappedBlock(blkKey, vBlk, wrapped);
          });
        } else {
          __send('ios_ssl', {
            event: 'Network.verify_block',
            outcome: _isNullPtr(blkPtr) ? 'null_block' : 'unpin_unavailable'
          });
        }
      }
    });
  }

  var nwTlsCreateFn = _findNetExport('nw_tls_create_options');
  if (nwTlsCreateFn) {
    _attachOnce(nwTlsCreateFn, {
      onEnter: function () {
        __send('ios_ssl', { event: 'Network.nw_tls_options', outcome: 'observed' });
      }
    });
  }

  /* 4. Flutter / BoringSSL TLS hooks (activated only when Flutter/BoringSSL module is loaded) */
  function _findBoringSslModule() {
    if (typeof Process === 'undefined') return null;
    var cands = ['Flutter', 'Flutter.framework', 'BoringSSL', 'openssl'];
    if (Process.findModuleByName) {
      for (var i = 0; i < cands.length; i++) {
        var mod = __safe(function () { return Process.findModuleByName(cands[i]); });
        if (mod) return mod;
      }
    }
    if (Process.enumerateModules) {
      var allMods = __safe(function () { return Process.enumerateModules(); }) || [];
      for (var j = 0; j < allMods.length; j++) {
        var mn = String(allMods[j].name || '');
        if (/flutter|boringssl/i.test(mn)) return allMods[j];
      }
    }
    return null;
  }

  var boringMod = _findBoringSslModule();
  if (boringMod) {
    var modName = String(boringMod.name || 'Flutter');
    var hookedBoring = false;

    function _findBoringSym(sym) {
      var addr = _findExport(modName, sym);
      if (addr) return addr;
      if (boringMod.findExportByName) {
        addr = __safe(function () { return boringMod.findExportByName(sym); });
        if (addr) return addr;
      }
      return null;
    }

    function _getVerifyOkCb() {
      if (_customVerifyBypassCb) return _customVerifyBypassCb;
      if (typeof NativeCallback === 'function') {
        _customVerifyBypassCb = new NativeCallback(function () {
          return 0; /* ssl_verify_ok */
        }, 'int', ['pointer', 'pointer']);
      }
      return _customVerifyBypassCb;
    }

    var customVerifySyms = ['SSL_CTX_set_custom_verify', 'SSL_set_custom_verify'];
    for (var cvIdx = 0; cvIdx < customVerifySyms.length; cvIdx++) {
      (function (symName) {
        var addr = _findBoringSym(symName);
        if (!addr) return;
        if (_attachOnce(addr, {
          onEnter: function (args) {
            var opts = __opts() || {};
            if (opts.unpin) {
              var cb = _getVerifyOkCb();
              if (cb) args[2] = cb;
              __send('ios_ssl', {
                event: 'BoringSSL.' + symName + '.unpin',
                module: modName,
                trusted: true,
                outcome: 'bypassed'
              });
            } else {
              __send('ios_ssl', {
                event: 'BoringSSL.' + symName,
                module: modName,
                outcome: 'custom_verifier'
              });
            }
          }
        })) {
          hookedBoring = true;
        }
      })(customVerifySyms[cvIdx]);
    }

    var setVerifySyms = ['SSL_CTX_set_verify', 'SSL_set_verify'];
    for (var svIdx = 0; svIdx < setVerifySyms.length; svIdx++) {
      (function (symName) {
        var addr = _findBoringSym(symName);
        if (!addr) return;
        if (_attachOnce(addr, {
          onEnter: function (args) {
            var opts = __opts() || {};
            if (opts.unpin && typeof ptr === 'function') {
              args[1] = ptr(0); /* SSL_VERIFY_NONE */
              args[2] = ptr(0);
              __send('ios_ssl', {
                event: 'BoringSSL.' + symName + '.unpin',
                module: modName,
                trusted: true,
                outcome: 'bypassed'
              });
            } else {
              var mode = (args[1] && args[1].toInt32) ? args[1].toInt32() : Number(args[1]);
              __send('ios_ssl', {
                event: 'BoringSSL.' + symName,
                module: modName,
                mode: mode,
                outcome: mode === 0 ? 'trust_disabled' : 'observed'
              });
            }
          }
        })) {
          hookedBoring = true;
        }
      })(setVerifySyms[svIdx]);
    }

    var verifyChainAddr = _findBoringSym('ssl_crypto_x509_session_verify_cert_chain') || _findBoringSym('ssl_verify_peer_cert');
    if (verifyChainAddr) {
      if (_attachOnce(verifyChainAddr, {
        onLeave: function (retval) {
          var opts = __opts() || {};
          if (opts.unpin && typeof ptr === 'function') {
            retval.replace(ptr(1));
            __send('ios_ssl', {
              event: 'BoringSSL.verify_cert_chain.unpin',
              module: modName,
              trusted: true,
              outcome: 'bypassed'
            });
            return;
          }
          var ok = Boolean(retval && retval.toInt32 && retval.toInt32() === 1);
          __send('ios_ssl', {
            event: 'BoringSSL.verify_cert_chain',
            module: modName,
            trusted: ok,
            outcome: ok ? 'accepted' : 'rejected'
          });
        }
      })) {
        hookedBoring = true;
      }
    }

    var getVerifyAddr = _findBoringSym('SSL_get_verify_result');
    if (getVerifyAddr) {
      if (_attachOnce(getVerifyAddr, {
        onLeave: function (retval) {
          var opts = __opts() || {};
          if (opts.unpin && typeof ptr === 'function') {
            retval.replace(ptr(0)); /* X509_V_OK */
            __send('ios_ssl', {
              event: 'BoringSSL.SSL_get_verify_result.unpin',
              module: modName,
              trusted: true,
              outcome: 'bypassed'
            });
            return;
          }
          var vRes = (retval && retval.toInt32) ? retval.toInt32() : Number(retval);
          __send('ios_ssl', {
            event: 'BoringSSL.SSL_get_verify_result',
            module: modName,
            trusted: vRes === 0,
            outcome: vRes === 0 ? 'accepted' : 'rejected'
          });
        }
      })) {
        hookedBoring = true;
      }
    }

    // Fallback debug symbol / instruction scan when BoringSSL symbols are stripped in Flutter.framework
    if (!hookedBoring) {
      __safe(function () {
        var syms = (boringMod && typeof boringMod.enumerateSymbols === 'function')
          ? boringMod.enumerateSymbols()
          : (typeof Module !== 'undefined' && typeof Module.enumerateSymbols === 'function')
            ? Module.enumerateSymbols(modName)
            : [];
        syms = syms || [];
        for (var k = 0; k < syms.length; k++) {
          var sn = String(syms[k].name || '');
          if (sn.indexOf('ssl_crypto_x509_session_verify_cert_chain') !== -1 ||
              sn.indexOf('ssl_verify_peer_cert') !== -1) {
            if (_attachOnce(syms[k].address, {
              onLeave: function (retval) {
                var opts = __opts() || {};
                if (opts.unpin && typeof ptr === 'function') {
                  retval.replace(ptr(1));
                  __send('ios_ssl', {
                    event: 'BoringSSL.verify_cert_chain.unpin',
                    module: modName,
                    trusted: true,
                    outcome: 'bypassed'
                  });
                  return;
                }
                var ok = Boolean(retval && retval.toInt32 && retval.toInt32() === 1);
                __send('ios_ssl', {
                  event: 'BoringSSL.verify_cert_chain',
                  module: modName,
                  trusted: ok,
                  outcome: ok ? 'accepted' : 'rejected'
                });
              }
            })) {
              hookedBoring = true;
              break;
            }
          }
        }
      });
    }

    var boringUnavailReason = '';
    var boringMatchCount = 0;
    if (!hookedBoring && typeof Memory !== 'undefined' && Memory.scanSync &&
        typeof Process !== 'undefined' && Process.arch === 'arm64' && boringMod.base && boringMod.size) {
      var bOpts = __opts() || {};
      if (bOpts.unpin) {
        try {
          // ssl_crypto_x509_session_verify_cert_chain arm64 prologue (FF 83 01 D1 / F6 57 BD A9)
          var pattern = 'FF 83 01 D1 F6 57 BD A9 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 94';
          var matches = Memory.scanSync(boringMod.base, boringMod.size, pattern) || [];
          boringMatchCount = matches.length;
          if (matches.length === 1 && matches[0] && matches[0].address) {
            if (_attachOnce(matches[0].address, {
              onLeave: function (retval) {
                var opts = __opts() || {};
                if (opts.unpin && typeof ptr === 'function') {
                  retval.replace(ptr(1));
                  __send('ios_ssl', {
                    event: 'BoringSSL.pattern_verify.unpin',
                    module: modName,
                    trusted: true,
                    outcome: 'bypassed'
                  });
                }
              }
            })) {
              hookedBoring = true;
            } else {
              boringUnavailReason = 'attach_failed';
            }
          } else if (matches.length > 1) {
            boringUnavailReason = 'ambiguous_pattern_match';
          } else {
            boringUnavailReason = 'no_exports_or_pattern_match';
          }
        } catch (scanErr) {
          boringUnavailReason = 'pattern_scan_error';
        }
      } else {
        boringUnavailReason = 'stripped_symbols_unpin_disabled';
      }
    }

    var utilEvent = {
      event: hookedBoring ? 'native_ssl_hooked' : 'native_ssl_hook_unavailable',
      module: modName
    };
    if (!hookedBoring && boringUnavailReason) {
      utilEvent.reason = boringUnavailReason;
      if (boringUnavailReason !== 'stripped_symbols_unpin_disabled' && boringUnavailReason !== 'pattern_scan_error') {
        utilEvent.match_count = boringMatchCount;
      }
    }
    __send('_util', utilEvent);
  }
});
