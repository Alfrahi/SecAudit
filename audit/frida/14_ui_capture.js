/* UI privacy & capture hooks: NotificationManager, ClipboardManager writes, FLAG_SECURE / MediaProjection.
 * Never reads or emits notification body text or clipboard string values.
 */
__register(function () {
  var FLAG_SECURE = 0x2000;

  function _readField(obj, fieldName) {
    return __safe(function () {
      if (!obj || obj[fieldName] === undefined || obj[fieldName] === null) return null;
      var v = obj[fieldName];
      return v && v.value !== undefined ? v.value : v;
    });
  }

  __install('android.app.NotificationManager', 240, function (NM) {
    if (!NM.notify || !NM.notify.overloads) return;
    var ovs = NM.notify.overloads;
    for (var i = 0; i < ovs.length; i++) {
      (function (ov) {
        ov.implementation = function () {
          var self = this;
          var args = Array.prototype.slice.call(arguments);
          var hasTag = args.length >= 3 && typeof args[0] === 'string';
          var nid = hasTag ? args[1] : args[0];
          var notif = hasTag ? args[2] : args[1];
          var vis = _readField(notif, 'visibility');
          var flags = _readField(notif, 'flags');
          var sensHint = false;
          var extrasKeys = __safe(function () {
            var ex = _readField(notif, 'extras');
            var ks = ex && ex.keySet ? ex.keySet() : null;
            return ks ? ks.toArray() : null;
          });
          if (extrasKeys) {
            for (var k = 0; k < extrasKeys.length; k++) {
              if (SENSITIVE.test(String(extrasKeys[k]))) {
                sensHint = true;
                break;
              }
            }
          }
          __send('ui_capture', {
            event: 'notification_post',
            cls: 'android.app.NotificationManager',
            method: 'notify',
            id: typeof nid === 'number' ? nid : null,
            has_tag: !!hasTag,
            visibility: typeof vis === 'number' ? vis : null,
            flags: typeof flags === 'number' ? flags : 0,
            sensitive_hint: sensHint,
          });
          return ov.apply(self, args);
        };
      })(ovs[i]);
    }
  });

  __install('android.content.ClipboardManager', 240, function (CM) {
    if (!CM.setPrimaryClip || !CM.setPrimaryClip.overloads) return;
    var ovs = CM.setPrimaryClip.overloads;
    for (var i = 0; i < ovs.length; i++) {
      (function (ov) {
        ov.implementation = function (clip) {
          var self = this;
          var desc = __safe(function () { return clip ? clip.getDescription() : null; });
          var labelStr = __safe(function () {
            var lbl = desc ? desc.getLabel() : null;
            return lbl ? lbl.toString() : '';
          }) || '';
          var itemCount = __safe(function () { return clip ? clip.getItemCount() : 0; });
          var isSensitiveFlag = !!__safe(function () {
            var ex = desc && desc.getExtras ? desc.getExtras() : null;
            return ex ? ex.getBoolean('android.content.extra.IS_SENSITIVE', false) : false;
          });
          __send('ui_capture', {
            event: 'clipboard_write',
            cls: 'android.content.ClipboardManager',
            method: 'setPrimaryClip',
            items: typeof itemCount === 'number' ? itemCount : 0,
            label_len: labelStr.length,
            sensitive: SENSITIVE.test(labelStr),
            is_sensitive_flag: isSensitiveFlag,
          });
          return ov.apply(self, arguments);
        };
      })(ovs[i]);
    }
  });

  __install('android.view.Window', 240, function (Win) {
    if (Win.setFlags && Win.setFlags.overloads) {
      var sfOvs = Win.setFlags.overloads;
      for (var i = 0; i < sfOvs.length; i++) {
        (function (ov) {
          ov.implementation = function (flags, mask) {
            var self = this;
            var f = typeof flags === 'number' ? flags : 0;
            var m = typeof mask === 'number' ? mask : 0;
            if ((m & FLAG_SECURE) !== 0) {
              __send('ui_capture', {
                event: 'window_flag_secure',
                cls: 'android.view.Window',
                method: 'setFlags',
                op: 'setFlags',
                flag_secure: (f & FLAG_SECURE) !== 0,
              });
            }
            return ov.apply(self, arguments);
          };
        })(sfOvs[i]);
      }
    }
    if (Win.addFlags && Win.addFlags.overloads) {
      var afOvs = Win.addFlags.overloads;
      for (var j = 0; j < afOvs.length; j++) {
        (function (ov) {
          ov.implementation = function (flags) {
            var self = this;
            var f = typeof flags === 'number' ? flags : 0;
            if ((f & FLAG_SECURE) !== 0) {
              __send('ui_capture', {
                event: 'window_flag_secure',
                cls: 'android.view.Window',
                method: 'addFlags',
                op: 'addFlags',
                flag_secure: true,
              });
            }
            return ov.apply(self, arguments);
          };
        })(afOvs[j]);
      }
    }
  });

  __install('android.media.projection.MediaProjectionManager', 3, function (MPM) {
    var mMethods = ['createScreenCaptureIntent', 'getMediaProjection'];
    for (var i = 0; i < mMethods.length; i++) {
      var m = mMethods[i];
      if (!MPM[m] || !MPM[m].overloads) continue;
      for (var j = 0; j < MPM[m].overloads.length; j++) {
        (function (ov, name) {
          ov.implementation = function () {
            var self = this;
            __send('ui_capture', {
              event: 'screen_capture_api',
              cls: 'android.media.projection.MediaProjectionManager',
              method: name,
              operation: name,
            });
            return ov.apply(self, arguments);
          };
        })(MPM[m].overloads[j], m);
      }
    }
  }, true);

  __install('android.hardware.display.DisplayManager', 3, function (DM) {
    if (!DM.createVirtualDisplay || !DM.createVirtualDisplay.overloads) return;
    var ovs = DM.createVirtualDisplay.overloads;
    for (var i = 0; i < ovs.length; i++) {
      (function (ov) {
        ov.implementation = function () {
          var self = this;
          var args = Array.prototype.slice.call(arguments);
          var flags = 0;
          if (args.length >= 6 && typeof args[5] === 'number') {
            flags = args[5];
          } else if (args.length >= 1 && args[0] && typeof args[0] !== 'string') {
            var cfgFlags = __safe(function () {
              return args[0].getFlags ? args[0].getFlags() : null;
            });
            if (typeof cfgFlags === 'number') {
              flags = cfgFlags;
            }
          }
          __send('ui_capture', {
            event: 'virtual_display',
            cls: 'android.hardware.display.DisplayManager',
            method: 'createVirtualDisplay',
            flags: flags,
          });
          return ov.apply(self, args);
        };
      })(ovs[i]);
    }
  }, true);
});
