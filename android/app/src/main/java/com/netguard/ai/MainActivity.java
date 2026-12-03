package com.netguard.ai;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.DownloadManager;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.util.Base64;
import android.view.View;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.MimeTypeMap;
import android.webkit.URLUtil;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.OnBackPressedCallback;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;

public class MainActivity extends AppCompatActivity {

    private static final String TARGET_HOST = "netguardai.duckdns.org";

    private WebView webView;
    private ProgressBar topProgressBar;
    private LinearLayout splashOverlay;
    private LinearLayout offlineOverlay;
    private TextView offlineDetailText;

    private ValueCallback<Uri[]> fileUploadCallback;
    private ActivityResultLauncher<Intent> fileChooserLauncher;

    private boolean splashDismissed = false;
    private boolean pageHadError = false;
    private long lastBackPressMs = 0L;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        webView = findViewById(R.id.webView);
        topProgressBar = findViewById(R.id.topProgressBar);
        splashOverlay = findViewById(R.id.splashOverlay);
        offlineOverlay = findViewById(R.id.offlineOverlay);
        offlineDetailText = findViewById(R.id.offlineDetailText);
        Button retryButton = findViewById(R.id.retryButton);

        // Register file picker launcher for PCAP / CSV uploads inside Streamlit
        fileChooserLauncher = registerForActivityResult(
                new ActivityResultContracts.StartActivityForResult(),
                result -> {
                    if (fileUploadCallback == null) {
                        return;
                    }
                    Uri[] results = null;
                    if (result.getResultCode() == Activity.RESULT_OK && result.getData() != null) {
                        Intent data = result.getData();
                        if (data.getClipData() != null) {
                            int count = data.getClipData().getItemCount();
                            results = new Uri[count];
                            for (int i = 0; i < count; i++) {
                                results[i] = data.getClipData().getItemAt(i).getUri();
                            }
                        } else if (data.getData() != null) {
                            results = new Uri[]{data.getData()};
                        }
                    }
                    fileUploadCallback.onReceiveValue(results);
                    fileUploadCallback = null;
                }
        );

        configureWebView();
        configureBackNavigation();

        retryButton.setOnClickListener(v -> loadConsoleUrl());

        // Fallback timer so splash screen never gets stuck on slow mobile networks
        new Handler(Looper.getMainLooper()).postDelayed(this::dismissSplash, 9000);

        if (savedInstanceState != null) {
            webView.restoreState(savedInstanceState);
            dismissSplash();
        } else {
            loadConsoleUrl();
        }
    }

    private void loadConsoleUrl() {
        pageHadError = false;
        offlineOverlay.setVisibility(View.GONE);
        if (!isNetworkAvailable()) {
            showOfflineScreen("No active Wi-Fi or mobile data connection detected.");
            dismissSplash();
            return;
        }
        webView.loadUrl(getString(R.string.console_url));
    }

    @SuppressLint("SetJavaScriptEnabled")
    private void configureWebView() {
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setDatabaseEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setUseWideViewPort(true);
        settings.setLoadWithOverviewMode(true);
        settings.setSupportZoom(true);
        settings.setBuiltInZoomControls(true);
        settings.setDisplayZoomControls(false);
        settings.setMediaPlaybackRequiresUserGesture(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE);
        settings.setCacheMode(WebSettings.LOAD_DEFAULT);

        webView.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        webView.setVerticalScrollBarEnabled(true);
        webView.setHorizontalScrollBarEnabled(false);
        webView.setScrollBarStyle(View.SCROLLBARS_INSIDE_OVERLAY);
        webView.setNestedScrollingEnabled(true);

        // Enable persistent session cookies for multi-tenant authentication
        CookieManager cookieManager = CookieManager.getInstance();
        cookieManager.setAcceptCookie(true);
        cookieManager.setAcceptThirdPartyCookies(webView, true);

        // Bridge for blob:/data: downloads generated by Streamlit st.download_button
        webView.addJavascriptInterface(new BlobDownloadBridge(), "NetGuardAndroid");

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageStarted(WebView view, String url, Bitmap favicon) {
                pageHadError = false;
                topProgressBar.setVisibility(View.VISIBLE);
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                topProgressBar.setVisibility(View.GONE);
                if (!pageHadError) {
                    offlineOverlay.setVisibility(View.GONE);
                }
                // Ensure smooth 60fps bi-directional momentum scrolling inside Streamlit containers
                String scrollFixJs =
                        "(function(){" +
                        "if(document.getElementById('ng-mobile-scroll-fix'))return;" +
                        "var s=document.createElement('style');" +
                        "s.id='ng-mobile-scroll-fix';" +
                        "s.textContent='html,body,[data-testid=\"stAppViewContainer\"],[data-testid=\"stMain\"],section.main,[data-testid=\"stSidebarContent\"]{-webkit-overflow-scrolling:touch !important;overscroll-behavior-y:auto !important;touch-action:pan-y pan-x !important;}';" +
                        "document.head.appendChild(s);" +
                        "})();";
                view.evaluateJavascript(scrollFixJs, null);
                dismissSplash();
                CookieManager.getInstance().flush();
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                String host = uri.getHost() != null ? uri.getHost().toLowerCase() : "";
                if (host.contains(TARGET_HOST) || host.contains("onrender.com") || host.equals("localhost") || host.equals("127.0.0.1")) {
                    return false;
                }
                // External links (e.g. MITRE ATT&CK / GitHub) open in system browser
                try {
                    Intent external = new Intent(Intent.ACTION_VIEW, uri);
                    startActivity(external);
                } catch (Exception ignored) {
                }
                return true;
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame()) {
                    pageHadError = true;
                    topProgressBar.setVisibility(View.GONE);
                    dismissSplash();
                    showOfflineScreen("Server unreachable (" + error.getDescription() + "). Verify EC2/Render status and retry.");
                }
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onProgressChanged(WebView view, int newProgress) {
                topProgressBar.setProgress(newProgress);
                if (newProgress >= 85 && !pageHadError) {
                    dismissSplash();
                }
            }

            @Override
            public boolean onShowFileChooser(
                    WebView webView,
                    ValueCallback<Uri[]> filePathCallback,
                    FileChooserParams fileChooserParams
            ) {
                if (fileUploadCallback != null) {
                    fileUploadCallback.onReceiveValue(null);
                }
                fileUploadCallback = filePathCallback;

                Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");
                try {
                    fileChooserLauncher.launch(Intent.createChooser(intent, "Select File for NetGuard AI"));
                } catch (Exception e) {
                    fileUploadCallback = null;
                    Toast.makeText(MainActivity.this, "No file picker available", Toast.LENGTH_SHORT).show();
                    return false;
                }
                return true;
            }
        });

        webView.setDownloadListener((url, userAgent, contentDisposition, mimeType, contentLength) -> {
            if (url == null) return;
            String fileName = URLUtil.guessFileName(url, contentDisposition, mimeType);
            if (url.startsWith("blob:") || url.startsWith("data:")) {
                String js = "javascript:(function() {" +
                        "var xhr = new XMLHttpRequest();" +
                        "xhr.open('GET', '" + url.replace("'", "\\'") + "', true);" +
                        "xhr.responseType = 'blob';" +
                        "xhr.onload = function() {" +
                        "  var reader = new FileReader();" +
                        "  reader.onloadend = function() {" +
                        "    NetGuardAndroid.saveBase64File(reader.result, '" + fileName.replace("'", "\\'") + "', '" + (mimeType != null ? mimeType : "application/octet-stream") + "');" +
                        "  };" +
                        "  reader.readAsDataURL(xhr.response);" +
                        "};" +
                        "xhr.send();" +
                        "})();";
                webView.evaluateJavascript(js, null);
                return;
            }

            try {
                DownloadManager.Request req = new DownloadManager.Request(Uri.parse(url));
                req.setMimeType(mimeType);
                req.addRequestHeader("User-Agent", userAgent);
                String cookies = CookieManager.getInstance().getCookie(url);
                if (cookies != null) req.addRequestHeader("Cookie", cookies);
                req.setTitle(fileName);
                req.setDescription("Downloading from NetGuard AI SOC...");
                req.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
                req.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, fileName);

                DownloadManager dm = (DownloadManager) getSystemService(DOWNLOAD_SERVICE);
                if (dm != null) {
                    dm.enqueue(req);
                    Toast.makeText(this, "Downloading " + fileName + " to Downloads", Toast.LENGTH_SHORT).show();
                }
            } catch (Exception e) {
                Toast.makeText(this, "Download error: " + e.getMessage(), Toast.LENGTH_SHORT).show();
            }
        });
    }

    private void configureBackNavigation() {
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                if (webView.canGoBack()) {
                    webView.goBack();
                    return;
                }
                long now = System.currentTimeMillis();
                if (now - lastBackPressMs < 2000) {
                    finish();
                } else {
                    lastBackPressMs = now;
                    Toast.makeText(MainActivity.this, "Press back again to exit NetGuard AI", Toast.LENGTH_SHORT).show();
                }
            }
        });
    }

    private void dismissSplash() {
        if (splashDismissed || splashOverlay == null) return;
        splashDismissed = true;
        splashOverlay.animate()
                .alpha(0f)
                .setDuration(300)
                .withEndAction(() -> splashOverlay.setVisibility(View.GONE))
                .start();
    }

    private void showOfflineScreen(String detail) {
        if (offlineDetailText != null && detail != null) {
            offlineDetailText.setText(detail);
        }
        offlineOverlay.setVisibility(View.VISIBLE);
    }

    private boolean isNetworkAvailable() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) return false;
        Network network = cm.getActiveNetwork();
        if (network == null) return false;
        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
        return caps != null && (
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        );
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        webView.saveState(outState);
    }

    private class BlobDownloadBridge {
        @JavascriptInterface
        public void saveBase64File(String dataUri, String fileName, String mimeType) {
            try {
                String cleanBase64 = dataUri.contains(",") ? dataUri.split(",", 2)[1] : dataUri;
                byte[] bytes = Base64.decode(cleanBase64, Base64.DEFAULT);
                String resolvedMime = mimeType;
                if (resolvedMime == null || resolvedMime.isEmpty()) {
                    String ext = MimeTypeMap.getFileExtensionFromUrl(fileName);
                    resolvedMime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
                }
                if (resolvedMime == null) resolvedMime = "application/octet-stream";

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    ContentValues values = new ContentValues();
                    values.put(MediaStore.Downloads.DISPLAY_NAME, fileName);
                    values.put(MediaStore.Downloads.MIME_TYPE, resolvedMime);
                    values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);

                    ContentResolver resolver = getContentResolver();
                    Uri itemUri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                    if (itemUri != null) {
                        try (OutputStream out = resolver.openOutputStream(itemUri)) {
                            if (out != null) out.write(bytes);
                        }
                    }
                } else {
                    File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
                    if (!dir.exists()) dir.mkdirs();
                    File outFile = new File(dir, fileName);
                    try (FileOutputStream fos = new FileOutputStream(outFile)) {
                        fos.write(bytes);
                    }
                }
                runOnUiThread(() -> Toast.makeText(MainActivity.this, "Saved " + fileName + " to Downloads", Toast.LENGTH_LONG).show());
            } catch (Exception e) {
                runOnUiThread(() -> Toast.makeText(MainActivity.this, "Save failed: " + e.getMessage(), Toast.LENGTH_SHORT).show());
            }
        }
    }
}
