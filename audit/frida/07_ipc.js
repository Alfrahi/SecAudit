/* 07_ipc.js - exported component entry points and Intent consumption.
 *
 * The app's own activity classes are enumerated 2.5s after boot and can be
 * (re)loaded after that, so each activity hook goes through the retrying
 * __install() from _util.js: a bare Java.use() inside the
 * enumeration discarded failures with an empty catch, losing the very
 * `from_intent` extras DYN-IPC-EXTRAS is derived from.
 */
__register(function () {
  // package-shaped prefix + a component-suffixed class name
  var COMPONENT_RE = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+\.(?:[A-Za-z0-9_.]*Activity|[A-Za-z0-9_.]*Service|[A-Za-z0-9_.]*Receiver|[A-Za-z0-9_.]*Provider)$/;

  // SDK roots their owners reserve (com.google.*, com.facebook.*): a
  // component under them belongs to a bundled SDK, not to the app shipping it.
  var RESERVED_SDK_PREFIXES = ['com.google.', 'com.facebook.'];

  // A class is one of the app's own components when its package prefix is any
  // package-shaped token - the old (com|net|io|org|me) shortlist silently
  // skipped every app packaged elsewhere (de./uk./tv./app./dev./co./...),
  // losing its exported components entirely - and it is neither the platform
  // itself, one of its support libraries or a language runtime (the shared
  // _FW_FRAME_PREFIXES, which also covers okhttp3/com.squareup/retrofit2/
  // org.apache/junit) nor a reserved SDK root.  The exclusions are not
  // cosmetic: a library component reported as the app's own is a false
  // positive, and enough of them can fill the 120-component enumeration cap
  // and hide the app's real components.
  function _isAppComponent(c) {
    if (_isFrameworkFrame(c)) return false;
    for (var i = 0; i < RESERVED_SDK_PREFIXES.length; i++) {
      if (c.indexOf(RESERVED_SDK_PREFIXES[i]) === 0) return false;
    }
    return COMPONENT_RE.test(c);
  }

  function hookActivity(name) {
    __install(name, 240, function (A) {
      if (!A.onCreate) return;
      A.onCreate.overload('android.os.Bundle').implementation = function (b) {
        // __safe() invokes its callback with no receiver, so a callback
        // reading `this` must capture the instance first (see AGENTS.md).
        var self = this;
        __send('ipc', {
          event: 'Activity.onCreate',
          component: name,
          from_intent: __safe(function () {
            var i = self.getIntent();
            if (!i) return null;
            return {
              action: i.getAction(),
              // the query string of a data URI is where tokens and other
              // per-request credentials ride; report the path only
              data: __clip(__stripQuery(i.getDataString()), 120),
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
                var a = self.getCallingActivity();
                return a ? String(a.getClassName()) : '';
              }, '')
            };
          })
        });
        return this.onCreate(b);
      };
    });
  }

  // Discover every activity/service/receiver in the app's package.
  // Deferred so classes loaded by the (re)launch are visible.
  //
  // Known limitation (verified on a device, Android 15): an activity class
  // must be hooked *after the app itself has loaded it*.  Issuing the hook
  // while the process is still suspended makes the bridge force-load a
  // duplicate Class object, so the replacement never runs and nothing is
  // reported - a silent coverage gap that hook_unavailable cannot detect.
  // Consequently the FIRST activity a process creates (usually the launch
  // activity, whose onCreate finishes before the enumeration below) is not
  // observed; hooks in place by then cover every later launch, including
  // the ones that carry attacker-controlled extras.  Do NOT "fix" this by
  // hooking the launch activity early - measured: it does not work.
  setTimeout(function () {
    __perf(function () {
      try {
        var pkgCls = [];
        Java.enumerateLoadedClasses({
          onMatch: function (c) {
            if (_isAppComponent(c)) {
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
    });
  }, 2500);

  // Content providers opened by the app
  __install('android.content.ContentResolver', 240, function (CR) {
    CR.query.overload('android.net.Uri', '[Ljava.lang.String;', 'java.lang.String',
                      '[Ljava.lang.String;', 'java.lang.String')
      .implementation = function (uri, proj, sel, args, sort) {
        __send('ipc', { event: 'ContentResolver.query', uri: __clip(String(uri), 160) });
        return this.query(uri, proj, sel, args, sort);
      };
  });

  // PendingIntent creation (PendingIntent.FLAG_MUTABLE vs PendingIntent.FLAG_IMMUTABLE)
  var FLAG_MUTABLE = 0x02000000;
  var FLAG_IMMUTABLE = 0x04000000;

  function _emitPendingIntent(intent, flags) {
    var f = typeof flags === 'number' ? flags : 0;
    var explicitMutable = (f & FLAG_MUTABLE) !== 0;
    var immutable = (f & FLAG_IMMUTABLE) !== 0 && !explicitMutable;
    var implicitMutable = !explicitMutable && !immutable;
    __send('ipc', {
      event: 'PendingIntent.getActivity',
      mutable: explicitMutable || implicitMutable,
      explicit_mutable: explicitMutable,
      implicit_mutable: implicitMutable,
      immutable: immutable,
      flags: f,
      target: __safe(function () {
        return intent && intent.getComponent && intent.getComponent()
          ? intent.getComponent().getClassName()
          : '';
      }) || ''
    });
  }

  __install('android.app.PendingIntent', 240, function (PI) {
    try {
      var ov4 = PI.getActivity.overload('android.content.Context', 'int', 'android.content.Intent', 'int');
      ov4.implementation = function (ctx, req, intent, flags) {
        _emitPendingIntent(intent, flags);
        return ov4.apply(this, arguments);
      };
    } catch (e) {}
    try {
      var ov5 = PI.getActivity.overload('android.content.Context', 'int', 'android.content.Intent', 'int', 'android.os.Bundle');
      ov5.implementation = function (ctx, req, intent, flags, options) {
        _emitPendingIntent(intent, flags);
        return ov5.apply(this, arguments);
      };
    } catch (e) {}
  });
});
