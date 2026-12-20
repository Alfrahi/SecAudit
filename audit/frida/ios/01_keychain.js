/* 01_keychain.js - Security.framework Keychain attribute metadata hooks.
 *
 * Inspects kSecClass, kSecAttrAccessible ('pdmn'), and kSecAttrAccessControl
 * ('accc') flags via SecAccessControlCreateWithFlags / SecAccessControlGetConstraints
 * on SecItemAdd / SecItemCopyMatching / SecItemUpdate without reading kSecValueData.
 */
__register(function () {
  var PDMN_MAP = {
    dk: 'kSecAttrAccessibleAlways',
    dku: 'kSecAttrAccessibleAlwaysThisDeviceOnly',
    ck: 'kSecAttrAccessibleAfterFirstUnlock',
    cku: 'kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly',
    ak: 'kSecAttrAccessibleWhenUnlocked',
    aku: 'kSecAttrAccessibleWhenUnlockedThisDeviceOnly',
    akpu: 'kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly',
    always: 'kSecAttrAccessibleAlways',
    alwaysthisdeviceonly: 'kSecAttrAccessibleAlwaysThisDeviceOnly',
    afterfirstunlock: 'kSecAttrAccessibleAfterFirstUnlock',
    afterfirstunlockthisdeviceonly: 'kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly',
    whenunlocked: 'kSecAttrAccessibleWhenUnlocked',
    whenunlockedthisdeviceonly: 'kSecAttrAccessibleWhenUnlockedThisDeviceOnly',
    whenpasscodesetthisdeviceonly: 'kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly'
  };

  // SecAccessControlCreateFlags bit positions from Security/SecAccessControl.h.
  // Logical combinator bits (or=0x4000, and=0x8000) are omitted so they are not
  // surfaced as standalone security mechanisms.
  var ACL_FLAG_BITS = [
    [0x1, 'userPresence'],
    [0x2, 'biometryAny'],
    [0x8, 'biometryCurrentSet'],
    [0x10, 'devicePasscode'],
    [0x20, 'watch'],
    [0x40000000, 'privateKeyUsage'],
    [0x80000000, 'applicationPassword']
  ];

  var MAX_ACL_CACHE = 256;
  var MAX_API_PROBE_ATTEMPTS = 50;
  var _aclCache = {};
  var _aclKeys = [];
  var _secApiProbeAttempts = 0;
  var _secApiResolved = false;
  var _secGetConstraints = null;
  var _secGetProtection = null;

  function _normalizePdmn(raw) {
    if (raw === null || raw === undefined) return '';
    var s = __clip(String(raw).trim(), 96);
    if (!s) return '';
    var low = s.toLowerCase().replace(/^\.+/, '');
    if (Object.prototype.hasOwnProperty.call(PDMN_MAP, low)) return PDMN_MAP[low];
    var prefix = 'ksecattraccessible';
    if (low.indexOf(prefix) === 0) {
      var suffix = low.slice(prefix.length);
      if (Object.prototype.hasOwnProperty.call(PDMN_MAP, suffix)) return PDMN_MAP[suffix];
    }
    return s;
  }

  // Note: __safe(fn) calls fn() with no `this` receiver; keep callbacks strictly
  // bound to closure arguments/locals rather than reading `this`.
  function _readFlagsMask(arg) {
    return __safe(function () {
      if (arg === null || arg === undefined) return null;
      if (typeof arg === 'number') return arg >>> 0;
      if (arg.toUInt32) return arg.toUInt32() >>> 0;
      if (arg.toInt32) return arg.toInt32() >>> 0;
      var n = Number(arg);
      return isNaN(n) ? null : (n >>> 0);
    });
  }

  function _decodeAclFlags(mask) {
    if (mask === null || mask === undefined) return [];
    var u = mask >>> 0;
    var names = [];
    for (var i = 0; i < ACL_FLAG_BITS.length; i++) {
      if ((u & ACL_FLAG_BITS[i][0]) !== 0) {
        names.push(ACL_FLAG_BITS[i][1]);
      }
    }
    return names;
  }

  function _ptrKey(v) {
    if (!v) return null;
    var target = v.handle ? v.handle : v;
    if (target.isNull && target.isNull()) return null;
    if (target._v !== undefined && target._v !== null) return 'mock:' + String(target._v);
    var s = __safe(function () { return target.toString(); });
    if (!s || s === '[object Object]') return null;
    return 'ptr:' + s;
  }

  function _rememberAcl(key, info) {
    if (!key) return;
    if (!Object.prototype.hasOwnProperty.call(_aclCache, key)) {
      if (_aclKeys.length >= MAX_ACL_CACHE) {
        var oldest = _aclKeys.shift();
        delete _aclCache[oldest];
      }
      _aclKeys.push(key);
    }
    _aclCache[key] = info;
  }

  function _findSecurityExport(symName) {
    var addr = __safe(function () {
      if (typeof Module !== 'undefined' && Module.findExportByName) {
        return Module.findExportByName('Security', symName);
      }
      return null;
    });
    if (addr) return addr;
    return __safe(function () {
      if (typeof Process !== 'undefined' && Process.findModuleByName) {
        var mod = Process.findModuleByName('Security');
        if (mod && mod.findExportByName) return mod.findExportByName(symName);
      }
      return null;
    });
  }

  function _probeSecAclApis() {
    if (_secApiResolved || _secApiProbeAttempts >= MAX_API_PROBE_ATTEMPTS) return;
    if (typeof NativeFunction === 'undefined') return;
    _secApiProbeAttempts += 1;
    __safe(function () {
      if (!_secGetConstraints) {
        var cAddr = _findSecurityExport('SecAccessControlGetConstraints');
        if (cAddr) _secGetConstraints = new NativeFunction(cAddr, 'pointer', ['pointer']);
      }
    });
    __safe(function () {
      if (!_secGetProtection) {
        var pAddr = _findSecurityExport('SecAccessControlGetProtection');
        if (pAddr) _secGetProtection = new NativeFunction(pAddr, 'pointer', ['pointer']);
      }
    });
    if (_secGetConstraints && _secGetProtection) {
      _secApiResolved = true;
    }
  }

  var _RECURSE_CONSTRAINT_KEYS = {
    od: true, dacl: true, cbio: true, osgn: true, oe: true, oa: true, ok: true,
    ock: true, odelete: true, cpar: true, cand: true, cor: true
  };
  var _KNOWN_CONSTRAINT_KEYS = {
    od: true, dacl: true, ck: true, cpar: true, prp: true, pkofn: true,
    ock: true, oe: true, oa: true, ok: true, odelete: true, cand: true, cor: true,
    cpo: true, cbio: true, pbioc: true, cup: true, cwp: true, crp: true, osgn: true
  };

  // Pragmatic traversal bounds (depth <= 8, <= 32 dict keys, <= 16 array elements)
  // cover nested compound constraints (e.g. od -> cor/cand -> array -> dict -> cbio -> pbioc)
  // while keeping hook overhead bounded; future OS releases may add deeper keys.
  function _collectConstraintKeys(obj, depth, seenKeys) {
    if (!obj || depth > 8) return false;
    if (obj.allKeys) {
      var keys = __safe(function () { return obj.allKeys(); });
      if (!keys || !keys.count) return false;
      var n = __safe(function () { return keys.count(); }) || 0;
      var foundAny = false;
      for (var i = 0; i < n && i < 32; i++) {
        var k = __safe(function () { return keys.objectAtIndex_(i); });
        if (!k) continue;
        var ks = __safe(function () { return k.toString(); });
        if (ks) {
          seenKeys[ks] = true;
          foundAny = true;
          if (Object.prototype.hasOwnProperty.call(_RECURSE_CONSTRAINT_KEYS, ks)) {
            var sub = __safe(function () { return obj.objectForKey_(k); });
            if (sub) _collectConstraintKeys(sub, depth + 1, seenKeys);
          }
        }
      }
      return foundAny;
    }
    if (obj.count && obj.objectAtIndex_) {
      var arrLen = __safe(function () { return obj.count(); }) || 0;
      var arrAny = false;
      for (var j = 0; j < arrLen && j < 16; j++) {
        var item = __safe(function () { return obj.objectAtIndex_(j); });
        if (item && _collectConstraintKeys(item, depth + 1, seenKeys)) arrAny = true;
      }
      return arrAny;
    }
    return false;
  }

  function _inspectAclFallback(aclObj) {
    var key = _ptrKey(aclObj);
    if (key && Object.prototype.hasOwnProperty.call(_aclCache, key)) {
      return _aclCache[key];
    }
    _probeSecAclApis();
    if (!_secGetConstraints && !_secGetProtection) return null;

    var aclHandle = aclObj && aclObj.handle ? aclObj.handle : aclObj;
    if (!aclHandle || (aclHandle.isNull && aclHandle.isNull())) return null;

    var info = {};
    var gotAny = false;

    if (_secGetProtection) {
      var protRaw = __safe(function () {
        var pPtr = _secGetProtection(aclHandle);
        if (!pPtr || (pPtr.isNull && pPtr.isNull())) return null;
        return new ObjC.Object(pPtr).toString();
      });
      if (protRaw) {
        info.protection_raw = __clip(protRaw, 96);
        info.protection = _normalizePdmn(protRaw);
        gotAny = true;
      }
    }

    if (_secGetConstraints) {
      var seenKeys = {};
      var inspected = __safe(function () {
        var cPtr = _secGetConstraints(aclHandle);
        if (!cPtr || (cPtr.isNull && cPtr.isNull())) return false;
        var cDict = new ObjC.Object(cPtr);
        return _collectConstraintKeys(cDict, 0, seenKeys);
      });
      if (inspected) {
        var inferred = [];
        if (seenKeys.cpo) inferred.push('userPresence');
        if (seenKeys.cbio) inferred.push(seenKeys.pbioc ? 'biometryCurrentSet' : 'biometryAny');
        if (seenKeys.cup) inferred.push('devicePasscode');
        if (seenKeys.cwp) inferred.push('watch');
        if (seenKeys.crp) inferred.push('applicationPassword');
        if (seenKeys.osgn) inferred.push('privateKeyUsage');

        var hasUnrecognized = false;
        for (var sk in seenKeys) {
          if (Object.prototype.hasOwnProperty.call(seenKeys, sk) &&
              !Object.prototype.hasOwnProperty.call(_KNOWN_CONSTRAINT_KEYS, sk)) {
            hasUnrecognized = true;
            break;
          }
        }
        if (inferred.length > 0 || !hasUnrecognized) {
          info.flag_names = inferred;
        }
        if (hasUnrecognized) {
          info.constraints_unrecognized = true;
        }
        info.source = 'SecAccessControlGetConstraints';
        gotAny = true;
      }
    }

    if (gotAny) {
      if (key) _rememberAcl(key, info);
      return info;
    }
    return null;
  }

  function _readDictMetadata(dictPtr) {
    return __safe(function () {
      if (!dictPtr || (dictPtr.isNull && dictPtr.isNull())) return {};
      var dict = new ObjC.Object(dictPtr);
      var out = {};
      var acc = dict.objectForKey_ ? dict.objectForKey_('pdmn') : null;
      if (acc && !(acc.isNull && acc.isNull())) {
        var accRaw = __clip(acc.toString(), 96);
        if (accRaw) {
          out.accessible_raw = accRaw;
          out.accessible = _normalizePdmn(accRaw);
        }
      }
      var secCls = dict.objectForKey_ ? dict.objectForKey_('class') : null;
      if (secCls && !(secCls.isNull && secCls.isNull())) {
        out.sec_class = __clip(secCls.toString(), 48);
      }
      var acl = dict.objectForKey_ ? dict.objectForKey_('accc') : null;
      if (acl && !(acl.isNull && acl.isNull())) {
        out.access_control = true;
        var aclInfo = _inspectAclFallback(acl);
        if (aclInfo) {
          if (aclInfo.flags !== null && aclInfo.flags !== undefined) {
            out.access_control_flags = aclInfo.flags;
          }
          if (aclInfo.flag_names !== undefined) {
            out.access_control_flag_names = aclInfo.flag_names;
          }
          if (aclInfo.constraints_unrecognized) {
            out.access_control_unrecognized = true;
          }
          if (aclInfo.source) {
            out.access_control_source = aclInfo.source;
          }
          if (!out.accessible && aclInfo.protection) {
            out.accessible = aclInfo.protection;
            if (aclInfo.protection_raw) out.accessible_raw = aclInfo.protection_raw;
          }
        }
      }
      return out;
    }) || {};
  }

  function _attachSecItem(symName, evName, argIndices) {
    var addr = _findSecurityExport(symName);
    if (!addr) {
      // Absent export means this surface's hooks never ran: report it as a
      // coverage gap instead of leaving the keychain silently unobserved.
      __send('_util', { event: 'sec_export_missing', module: 'Security', symbol: symName });
      return;
    }
    var indices = argIndices || [0];
    try {
      Interceptor.attach(addr, {
        onEnter: function (args) {
          var merged = { access_control: false };
          for (var i = 0; i < indices.length; i++) {
            var part = _readDictMetadata(args[indices[i]]);
            if (part.accessible) merged.accessible = part.accessible;
            if (part.accessible_raw) merged.accessible_raw = part.accessible_raw;
            if (part.sec_class) merged.sec_class = part.sec_class;
            if (part.access_control) {
              merged.access_control = true;
              // Clear query-dict ACL metadata before copying attributesToUpdate
              // so an uninspected update ACL never inherits stale query flags.
              delete merged.access_control_flags;
              delete merged.access_control_flag_names;
              delete merged.access_control_source;
              delete merged.access_control_unrecognized;
              if (part.access_control_flags !== undefined && part.access_control_flags !== null) {
                merged.access_control_flags = part.access_control_flags;
              }
              if (part.access_control_flag_names !== undefined) {
                merged.access_control_flag_names = part.access_control_flag_names;
              }
              if (part.access_control_unrecognized) {
                merged.access_control_unrecognized = true;
              }
              if (part.access_control_source) {
                merged.access_control_source = part.access_control_source;
              }
            }
          }
          this._meta = merged;
        },
        onLeave: function (retval) {
          var meta = this._meta || {};
          meta.event = evName;
          // errSecSuccess (0) is the only result that proves stored state;
          // every other OSStatus marks the call as a failed attempt.
          var st = __safe(function () { return retval.toInt32(); });
          meta.status = st;
          meta.ok = (st === 0);
          __send('ios_keychain', meta);
        }
      });
    } catch (e) {
      __send('_util', { event: 'installer_error', cls: 'Security.' + symName, msg: String(e) });
    }
  }

  try {
    var aclCreateAddr = _findSecurityExport('SecAccessControlCreateWithFlags');
    if (!aclCreateAddr) {
      __send('_util', {
        event: 'sec_export_missing',
        module: 'Security',
        symbol: 'SecAccessControlCreateWithFlags'
      });
    }
    if (aclCreateAddr) {
      Interceptor.attach(aclCreateAddr, {
        onEnter: function (args) {
          var protRaw = null;
          if (args[1] && !(args[1].isNull && args[1].isNull())) {
            protRaw = __safe(function () { return new ObjC.Object(args[1]).toString(); });
          }
          var mask = _readFlagsMask(args[2]);
          this._aclInfo = {
            protection_raw: protRaw ? __clip(protRaw, 96) : null,
            protection: protRaw ? _normalizePdmn(protRaw) : null,
            flags: mask,
            flag_names: _decodeAclFlags(mask),
            source: 'SecAccessControlCreateWithFlags'
          };
        },
        onLeave: function (retval) {
          var key = _ptrKey(retval);
          if (key && this._aclInfo) {
            _rememberAcl(key, this._aclInfo);
          }
        }
      });
    }
  } catch (e) {
    __send('_util', { event: 'installer_error', cls: 'Security.SecAccessControlCreateWithFlags', msg: String(e) });
  }

  _attachSecItem('SecItemAdd', 'SecItemAdd', [0]);
  _attachSecItem('SecItemCopyMatching', 'SecItemCopyMatching', [0]);
  _attachSecItem('SecItemUpdate', 'SecItemUpdate', [0, 1]);
});
