/* 01_keychain.js - Security.framework Keychain attribute metadata hooks.
 *
 * Inspects kSecClass, kSecAttrAccessible, and kSecAttrAccessControl presence
 * on SecItemAdd / SecItemCopyMatching / SecItemUpdate without reading kSecValueData.
 */
__register(function () {
  function _readDictMetadata(dictPtr) {
    return __safe(function () {
      if (!dictPtr || (dictPtr.isNull && dictPtr.isNull())) return {};
      var dict = new ObjC.Object(dictPtr);
      var out = {};
      var acc = dict.objectForKey_ ? dict.objectForKey_('pdmn') : null;
      if (acc) out.accessible = __clip(acc.toString(), 96);
      var secCls = dict.objectForKey_ ? dict.objectForKey_('class') : null;
      if (secCls) out.sec_class = __clip(secCls.toString(), 48);
      var acl = dict.objectForKey_ ? dict.objectForKey_('accc') : null;
      if (acl) out.access_control = true;
      return out;
    }) || {};
  }

  function _attachSecItem(symName, evName, argIndices) {
    var addr = (typeof Module !== 'undefined' && Module.findExportByName)
      ? Module.findExportByName('Security', symName)
      : null;
    if (!addr) return;
    var indices = argIndices || [0];
    Interceptor.attach(addr, {
      onEnter: function (args) {
        var merged = { access_control: false };
        for (var i = 0; i < indices.length; i++) {
          var part = _readDictMetadata(args[indices[i]]);
          if (part.accessible) merged.accessible = part.accessible;
          if (part.sec_class) merged.sec_class = part.sec_class;
          if (part.access_control) merged.access_control = true;
        }
        this._meta = merged;
      },
      onLeave: function (retval) {
        var meta = this._meta || {};
        meta.event = evName;
        meta.status = __safe(function () { return retval.toInt32(); });
        __send('ios_keychain', meta);
      }
    });
  }

  _attachSecItem('SecItemAdd', 'SecItemAdd', [0]);
  _attachSecItem('SecItemCopyMatching', 'SecItemCopyMatching', [0]);
  _attachSecItem('SecItemUpdate', 'SecItemUpdate', [0, 1]);
});
