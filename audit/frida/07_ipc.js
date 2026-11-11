/* 07_ipc.js - exported component entry points and Intent consumption. */
__register(function () {
  function hookActivity(name) {
    try {
      var A = Java.use(name);
      if (!A.onCreate) return;
      A.onCreate.overload('android.os.Bundle').implementation = function (b) {
        __send('ipc', {
          event: 'Activity.onCreate',
          component: name,
          from_intent: __safe(function () {
            var i = this.getIntent();
            if (!i) return null;
            return {
              action: i.getAction(),
              data: __clip(i.getDataString(), 120),
              extras: __safe(function () {
                var ex = i.getExtras();
                if (!ex) return null;
                var ks = ex.keySet();
                var out = [];
                for (var i = 0; i < ks.size(); i++) {
                  var key = String(ks.toArray()[i]);
                  out.push({ key: key, sensitive: SENSITIVE.test(key) });
                }
                return out;
              }, null),
              caller: __safe(function () {
                var a = this.getCallingActivity();
                return a ? String(a.getClassName()) : '';
              }, '')
            };
          })
        });
        return this.onCreate(b);
      };
    } catch (e) {}
  }

  // Discover every activity/service/receiver in the app's package.
  // Deferred so classes loaded by the (re)launch are visible.
  setTimeout(function () {
    try {
      var pkgCls = [];
      Java.enumerateLoadedClasses({
        onMatch: function (c) {
          if (/^(com|net|io|org|me)\.[A-Za-z0-9_.]*\.(?:[A-Za-z0-9_.]*Activity|[A-Za-z0-9_.]*Service|[A-Za-z0-9_.]*Receiver|[A-Za-z0-9_.]*Provider)$/.test(c)) {
            pkgCls.push(c);
          }
        },
        onComplete: function () {
          for (var i = 0; i < pkgCls.length && i < 120; i++) {
            var c = pkgCls[i];
            try { Java.use(c); } catch (e) {}
            if (/Activity/.test(c)) hookActivity(c);
          }
          __send('ipc', { event: 'discovered_components', count: pkgCls.length });
        }
      });
    } catch (e) { __send('ipc', { event: 'error', msg: String(e) }); }
  }, 2500);

  // Content providers opened by the app
  try {
    var CR = Java.use('android.content.ContentResolver');
    CR.query.overload('android.net.Uri', '[Ljava.lang.String;', 'java.lang.String',
                      '[Ljava.lang.String;', 'java.lang.String')
      .implementation = function (uri, proj, sel, args, sort) {
        __send('ipc', { event: 'ContentResolver.query', uri: __clip(String(uri), 160) });
        return this.query(uri, proj, sel, args, sort);
      };
  } catch (e) {}

  // PendingIntent creation
  try {
    var PI = Java.use('android.app.PendingIntent');
    PI.getActivity.overload('android.content.Context', 'int', 'android.content.Intent', 'int')
      .implementation = function (ctx, req, intent, flags) {
        __send('ipc', {
          event: 'PendingIntent.getActivity',
          mutable: !!(flags & 0x02000000), // FLAG_IMMUTABLE
          flags: flags,
          target: __safe(function () { return intent.getComponent() ? intent.getComponent().getClassName() : ''; }, '')
        });
        return this.getActivity(ctx, req, intent, flags);
      };
  } catch (e) {}
});
