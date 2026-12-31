/* 03_network.js - outbound request observation (passive, our own client only).
 *
 * Network classes are usually loaded by the app's own first request, i.e.
 * after our installer runs, so each class hook goes through the retrying
 * __install() from _util.js. Optional library hooks pass optional=true
 * and stay silent when absent.
 */
__register(function () {
  __install('java.net.URL', 240, function (URL) {
    URL.$init.overload('java.lang.String').implementation = function (spec) {
      var cleanUrl = __stripQuery(spec);
      var host = __extractHost(cleanUrl);
      __send('network', {
        event: 'URL',
        url: __clip(cleanUrl, 240),
        host: host,
        host_class: __hostClass(host),
        cleartext: /^(?:http|ws):/i.test(String(cleanUrl)),
        scheme: __safe(function () { return String(cleanUrl).split(':')[0]; }, '')
      });
      return this.$init(spec);
    };
  });

  __install('com.android.okhttp.internal.huc.HttpURLConnectionImpl', 240, function (HUC) {
    HUC.connect.implementation = function () {
      // __safe() invokes its callback with no receiver: capture the instance
      // (AGENTS.md) or this.getURL() throws and the event loses its URL.
      var self = this;
      var rawUrl = __safe(function () { return String(self.getURL()); }, '');
      var cleanUrl = __stripQuery(rawUrl);
      var host = __extractHost(cleanUrl);
      __send('network', {
        event: 'HttpURLConnection.connect',
        url: __clip(cleanUrl, 240),
        host: host,
        host_class: __hostClass(host),
        cleartext: /^(?:http|ws):/i.test(cleanUrl)
      });
      return this.connect();
    };
  });

  // OkHttp: observe requests/URLs/TLS, never bodies
  __install('okhttp3.internal.connection.RealCall', 240, function (RealCall) {
    RealCall.execute.implementation = function () {
      var self = this;
      var req = __safe(function () { return self.request(); }, null);
      var rawUrl = req ? (__safe(function () { return String(req.url()); }, '') || '') : '';
      var cleanUrl = __stripQuery(rawUrl);
      var host = __extractHost(cleanUrl);
      __send('network', {
        event: 'OkHttp.execute',
        method: req ? (__safe(function () { return req.method(); }, '') || '') : '',
        url: __clip(cleanUrl, 240),
        host: host,
        host_class: __hostClass(host),
        // Without this flag even a cleartext OkHttp request was demoted to an
        // informational note, because only the java.net.URL hook set it.
        cleartext: /^(?:http|ws):/i.test(cleanUrl),
        headers: __safe(function () {
          if (!req || !req.headers) return [];
          var names = req.headers().names();
          var arr = [];
          for (var i = 0; i < names.size(); i++) { arr.push(String(names.get(i))); }
          return arr; // names only, values withheld
        }, []),
        has_authorization: __safe(function () { return req && req.headers ? !!req.headers().get('Authorization') : false; }, false)
      });
      return this.execute();
    };

    // Async path: `enqueue()` is the call most modern OkHttp clients make.
    // Without it, every asynchronous request bypassed this hook entirely.
    RealCall.enqueue.implementation = function (cb) {
      var self = this;
      var req = __safe(function () { return self.request(); }, null);
      var rawUrl = req ? (__safe(function () { return String(req.url()); }, '') || '') : '';
      var cleanUrl = __stripQuery(rawUrl);
      var host = __extractHost(cleanUrl);
      __send('network', {
        event: 'OkHttp.enqueue',
        method: req ? (__safe(function () { return req.method(); }, '') || '') : '',
        url: __clip(cleanUrl, 240),
        host: host,
        host_class: __hostClass(host),
        cleartext: /^(?:http|ws):/i.test(cleanUrl)
      });
      return this.enqueue(cb);
    };
  }, true);

  // Any custom TLS socket factory that bypasses validation
  __install('javax.net.ssl.SSLSocketFactory', 240, function (SSLCF) {
    SSLCF.createSocket.overload('java.net.Socket', 'java.lang.String', 'int', 'boolean')
      .implementation = function (s, h, p, a) {
        __send('network', {
          event: 'SSLSocketFactory.createSocket',
          host: h,
          host_class: __hostClass(h)
        });
        return this.createSocket(s, h, p, a);
    };
  });
});
