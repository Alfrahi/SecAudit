package com.secaudit.occ.webviewipc;

import android.net.http.SslError;
import android.webkit.JavascriptInterface;
import android.webkit.SslErrorHandler;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/** WebView configuration defects and their hardened near-misses. */
public class WebViewSites {

    public void enableJavaScript(WebView webView) {
        // Defect: JavaScript enabled without a stated need.
        webView.getSettings().setJavaScriptEnabled(true);
    }

    public void disableJavaScript(WebView webView) {
        // Clean near-miss: JavaScript explicitly disabled.
        webView.getSettings().setJavaScriptEnabled(false);
    }

    public void exposeBridge(WebView webView) {
        // Defect: a JavaScript interface reachable by loaded pages.
        webView.addJavascriptInterface(new Bridge(), "synthBridge");
    }

    public void allowFileAccess(WebView webView) {
        // Defect: file access enabled for file:// pages.
        webView.getSettings().setAllowFileAccess(true);
    }

    public void allowUniversalAccess(WebView webView) {
        // Defect: universal file access lets local content read any origin.
        webView.getSettings().setAllowUniversalAccessFromFileURLs(true);
    }

    public void evalDynamic(WebView webView, String userInput) {
        // Defect: a dynamic script expression into evaluateJavascript.
        webView.evaluateJavascript("synthHandle(" + userInput + ")", null);
    }

    public WebViewClient insecureSslClient() {
        // Defect: the SSL-error callback proceeds through the error.
        return new WebViewClient() {
            @Override
            public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                handler.proceed();
            }
        };
    }

    public WebViewClient strictSslClient() {
        // Clean near-miss: the SSL-error callback cancels the load.
        return new WebViewClient() {
            @Override
            public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                handler.cancel();
            }
        };
    }

    public WebViewClient redirectingClient() {
        // Defect: the URL override loads the requested URL without validation.
        return new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                view.loadUrl(request.getUrl().toString());
                return true;
            }
        };
    }

    public WebViewClient filteringClient() {
        // Clean near-miss: the URL override only compares the host, it never loads.
        return new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return !"reports.corp-synth.test".equals(request.getUrl().getHost());
            }
        };
    }

    private static class Bridge {
        @JavascriptInterface
        public String describe() {
            return "synthetic bridge";
        }
    }
}