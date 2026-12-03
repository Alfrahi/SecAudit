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

  function _isExcludedPrefix(c) {
    if (!c || typeof c !== 'string') return true;
    if (_isFrameworkFrame(c)) return true;
    for (var i = 0; i < RESERVED_SDK_PREFIXES.length; i++) {
      if (c.indexOf(RESERVED_SDK_PREFIXES[i]) === 0) return true;
    }
    return false;
  }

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
    if (_isExcludedPrefix(c)) return false;
    return COMPONENT_RE.test(c);
  }

  var _BASE_SUPERCLASSES = {
    'android.app.Activity': 'activity',
    'androidx.appcompat.app.AppCompatActivity': 'activity',
    'androidx.fragment.app.FragmentActivity': 'activity',
    'androidx.activity.ComponentActivity': 'activity',
    'android.app.Service': 'service',
    'android.app.IntentService': 'service',
    'androidx.core.app.JobIntentService': 'service',
    'android.content.BroadcastReceiver': 'receiver',
    'android.content.ContentProvider': 'provider',
    'androidx.core.content.FileProvider': 'provider'
  };

  var _baseClasses = {};
  __install('android.app.Activity', 240, function (C) { _baseClasses.activity = C; }, true);
  __install('android.app.Service', 240, function (C) { _baseClasses.service = C; }, true);
  __install('android.content.BroadcastReceiver', 240, function (C) { _baseClasses.receiver = C; }, true);
  __install('android.content.ContentProvider', 240, function (C) { _baseClasses.provider = C; }, true);

  function _useLoadedClass(name) {
    return __safe(function () {
      return Java.use(name);
    });
  }

  function _buildManifestComponentMap() {
    var map = {};
    var opts = (typeof __opts === 'function' ? __opts() : globalThis.__SEC) || {};
    var mc = opts.manifestComponents;
    if (!mc || typeof mc !== 'object') return map;
    var bucketKinds = [
      ['activities', 'activity'],
      ['services', 'service'],
      ['receivers', 'receiver'],
      ['providers', 'provider']
    ];
    for (var i = 0; i < bucketKinds.length; i++) {
      var list = mc[bucketKinds[i][0]];
      var kind = bucketKinds[i][1];
      if (!Array.isArray(list)) continue;
      for (var j = 0; j < list.length; j++) {
        var nm = list[j];
        if (nm && typeof nm === 'string' && !_isExcludedPrefix(nm)) {
          map[nm] = kind;
        }
      }
    }
    return map;
  }

  function _suffixKind(c) {
    if (/Activity$/.test(c) || /Activity/.test(c)) return 'activity';
    if (/Service$/.test(c) || /Service/.test(c)) return 'service';
    if (/Receiver$/.test(c) || /Receiver/.test(c)) return 'receiver';
    if (/Provider$/.test(c) || /Provider/.test(c)) return 'provider';
    return null;
  }

  function _superclassKind(c) {
    var cand = _useLoadedClass(c);
    if (!cand) return null;
    if (cand.$super && _BASE_SUPERCLASSES[cand.$super]) return _BASE_SUPERCLASSES[cand.$super];
    if (cand.superclass && _BASE_SUPERCLASSES[cand.superclass]) return _BASE_SUPERCLASSES[cand.superclass];
    if (cand.superClass && _BASE_SUPERCLASSES[cand.superClass]) return _BASE_SUPERCLASSES[cand.superClass];

    var canAssign = true;
    var kinds = ['activity', 'service', 'receiver', 'provider'];
    if (cand.class) {
      for (var i = 0; i < kinds.length; i++) {
        var k = kinds[i];
        var base = _baseClasses[k];
        if (base && base.class && typeof base.class.isAssignableFrom === 'function') {
          var isSub = __safe(function () { return base.class.isAssignableFrom(cand.class); });
          if (isSub === true) return k;
        } else {
          canAssign = false;
        }
      }
      var walked = __safe(function () {
        if (!cand.class.getSuperclass) return null;
        var cur = cand.class.getSuperclass();
        var depth = 0;
        while (cur && depth < 16) {
          var nm = cur.getName ? String(cur.getName()) : '';
          if (_BASE_SUPERCLASSES[nm]) return _BASE_SUPERCLASSES[nm];
          cur = cur.getSuperclass ? cur.getSuperclass() : null;
          depth++;
        }
        return null;
      });
      if (walked) return walked;
      if (canAssign) return 'none';
    }
    return null;
  }

  function _extractIntentInfo(i, callingAct) {
    if (!i) return null;
    return {
      action: __safe(function () { return i.getAction(); }),
      // the query string of a data URI is where tokens and other
      // per-request credentials ride; report the path only
      data: __clip(__stripQuery(i.getDataString()), 120),
      extras: __safe(function () {
        var ex = i.getExtras();
        if (!ex) return null;
        var ks = ex.keySet();
        var out = [];
        for (var idx = 0; idx < ks.size(); idx++) {
          var key = String(ks.toArray()[idx]);
          out.push({ key: key, sensitive: SENSITIVE.test(key) });
        }
        return out;
      }, null),
      caller: callingAct ? __safe(function () {
        var a = callingAct.getCallingActivity();
        return a ? String(a.getClassName()) : '';
      }, '') : ''
    };
  }

  function hookActivity(name) {
    __install(name, 240, function (A) {
      if (!A.onCreate) return;
      var ov = A.onCreate.overload('android.os.Bundle');
      ov.implementation = function (b) {
        // __safe() invokes its callback with no receiver, so a callback
        // reading `this` must capture the instance first (see AGENTS.md).
        var self = this;
        __send('ipc', {
          event: 'Activity.onCreate',
          component: name,
          from_intent: __safe(function () {
            return _extractIntentInfo(self.getIntent(), self);
          })
        });
        return ov.apply(this, arguments);
      };
    });
  }

  function hookService(name) {
    __install(name, 240, function (S) {
      if (!S.onStartCommand || !S.onStartCommand.overloads) return;
      for (var i = 0; i < S.onStartCommand.overloads.length; i++) {
        (function (ov) {
          ov.implementation = function (intent) {
            __send('ipc', {
              event: 'Service.onStartCommand',
              component: name,
              from_intent: __safe(function () {
                return _extractIntentInfo(intent, null);
              })
            });
            return ov.apply(this, arguments);
          };
        })(S.onStartCommand.overloads[i]);
      }
    }, true);
  }

  function hookReceiver(name) {
    __install(name, 240, function (R) {
      if (!R.onReceive || !R.onReceive.overloads) return;
      for (var i = 0; i < R.onReceive.overloads.length; i++) {
        (function (ov) {
          ov.implementation = function (ctx, intent) {
            __send('ipc', {
              event: 'BroadcastReceiver.onReceive',
              component: name,
              from_intent: __safe(function () {
                return _extractIntentInfo(intent, null);
              })
            });
            return ov.apply(this, arguments);
          };
        })(R.onReceive.overloads[i]);
      }
    }, true);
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
        var manifestMap = _buildManifestComponentMap();
        var candidates = [];
        Java.enumerateLoadedClasses({
          onMatch: function (c) {
            if (!c || typeof c !== 'string' || c.charAt(0) === '[') return;
            if (_isExcludedPrefix(c)) return;
            if (manifestMap[c] || _isAppComponent(c)) {
              candidates.push(c);
              return;
            }
            if (c.indexOf('$') === -1 && !/\.(?:R|BuildConfig)$/.test(c)) {
              candidates.push(c);
            }
          },
          onComplete: function () {
            var pkgCls = [];
            var kindCounts = { activity: 0, service: 0, receiver: 0, provider: 0 };
            var inspected = 0;
            for (var i = 0; i < candidates.length && pkgCls.length < 120; i++) {
              var c = candidates[i];
              var kind = manifestMap[c] || null;
              if (!kind) {
                if (inspected >= 1500 && !COMPONENT_RE.test(c)) continue;
                inspected++;
                var sup = _superclassKind(c);
                if (sup && sup !== 'none') {
                  kind = sup;
                } else if (sup !== 'none' && COMPONENT_RE.test(c)) {
                  kind = _suffixKind(c);
                }
              }
              if (!kind) continue;
              pkgCls.push(c);
              kindCounts[kind] = (kindCounts[kind] || 0) + 1;
              _useLoadedClass(c);
              if (kind === 'activity') hookActivity(c);
              else if (kind === 'service') hookService(c);
              else if (kind === 'receiver') hookReceiver(c);
            }
            __send('ipc', {
              event: 'discovered_components',
              count: pkgCls.length,
              components: pkgCls,
              kinds: kindCounts
            });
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
