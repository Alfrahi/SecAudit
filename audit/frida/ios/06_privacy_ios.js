/* 06_privacy_ios.js - UIPasteboard & NSLog metadata hooks (never emit secret values). */
__register(function () {
  __install('UIPasteboard', function (Cls) {
    var setter = Cls['- setString:'];
    if (setter) {
      Interceptor.attach(setter.implementation, {
        onEnter: function (args) {
          var text = __safe(function () { return new ObjC.Object(args[2]).toString(); }) || '';
          __send('ios_privacy', {
            event: 'UIPasteboard.setString',
            len: text.length,
            sensitive: SENSITIVE.test(text)
          });
        }
      });
    }
    var getter = Cls['- string'];
    if (getter) {
      Interceptor.attach(getter.implementation, {
        onLeave: function (retval) {
          var text = __safe(function () {
            if (!retval || (retval.isNull && retval.isNull())) return '';
            return new ObjC.Object(retval).toString();
          }) || '';
          __send('ios_privacy', {
            event: 'UIPasteboard.string',
            len: text.length,
            sensitive: SENSITIVE.test(text)
          });
        }
      });
    }
  }, true);

  var nslog = (typeof Module !== 'undefined' && Module.findExportByName)
    ? Module.findExportByName('Foundation', 'NSLog')
    : null;
  if (nslog) {
    Interceptor.attach(nslog, {
      onEnter: function (args) {
        var fmt = __safe(function () { return new ObjC.Object(args[0]).toString(); }) || '';
        if (SENSITIVE.test(fmt)) {
          __send('ios_privacy', {
            event: 'NSLog',
            len: fmt.length,
            contains_sensitive: true
          });
        }
      }
    });
  }
});
