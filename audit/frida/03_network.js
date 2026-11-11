/* 03_network.js - outbound request observation (passive, our own client only). */
__register(function () {
  try {
    var URL = Java.use('java.net.URL');
    URL.$init.overload('java.lang.String').implementation = function (spec) {
      __send('network', {
        event: 'URL',
        url: __clip(spec, 240),
        cleartext: /^http:/.test(String(spec)),
        scheme: __safe(function () { return String(spec).split(':')[0]; }, '')
      });
      return this.$init(spec);
    };
  } catch (e) {}

  try {
    var HUC = Java.use('com.android.okhttp.internal.huc.HttpURLConnectionImpl');
    HUC.connect.implementation = function () {
      __send('network', {
        event: 'HttpURLConnection.connect',
        url: __clip(__safe(function () { return this.getURL().toString(); }, ''), 240)
      });
      return this.connect();
    };
  } catch (e) {}

  // OkHttp: observe requests/URLs/TLS, never bodies
  try {
    var RealCall = Java.use('okhttp3.internal.connection.RealCall');
    RealCall.execute.implementation = function () {
      var req = __safe(function () { return this.request(); }, null);
      __send('network', {
        event: 'OkHttp.execute',
        method: __safe(function () { return req.method(); }, ''),
        url: __clip(__safe(function () { return String(req.url()); }, ''), 240),
        headers: __safe(function () {
          var names = req.headers().names();
          var arr = [];
          for (var i = 0; i < names.size(); i++) { arr.push(String(names.get(i))); }
          return arr; // names only, values withheld
        }, []),
        has_authorization: __safe(function () { return !!req.headers().get('Authorization'); }, false)
      });
      return this.execute();
    };
  } catch (e) {}

  // Any custom TLS socket factory that bypasses validation
  try {
    var SSLCF = Java.use('javax.net.ssl.SSLSocketFactory');
    SSLCF.createSocket.overload('java.net.Socket', 'java.lang.String', 'int', 'boolean')
      .implementation = function (s, h, p, a) {
        __send('network', { event: 'SSLSocketFactory.createSocket', host: h });
        return this.createSocket(s, h, p, a);
      };
  } catch (e) {}
});
