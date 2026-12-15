export interface BuiltinFridaScript {
  id: string;
  platform: "android" | "ios";
  name: string;
  category: string;
  summary: string;
  fileName: string;
  code: string;
}

export const BUILTIN_FRIDA_SCRIPTS: BuiltinFridaScript[] = [
  {
    id: "android-ssl-unpin",
    platform: "android",
    name: "Android 全栈 SSL Pinning Bypass",
    category: "抓包绕过",
    summary: "同时覆盖 TrustManagerImpl、SSLContext、OkHttp3 CertificatePinner、WebViewClient 与 Conscrypt。",
    fileName: "mobius_android_ssl_unpin",
    code: `// Mobius Device Lab - Android Universal SSL Pinning Bypass
Java.perform(function () {
  console.log("[Mobius] Installing Android SSL Pinning Bypass...");

  // 1. TrustManagerImpl (Android 7+ Conscrypt)
  try {
    var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    TrustManagerImpl.verifyChain.implementation = function (untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
      console.log("[SSL-Bypass] TrustManagerImpl.verifyChain -> " + host);
      return untrustedChain;
    };
  } catch (e) {}

  // 2. SSLContext.init with permissive X509TrustManager
  try {
    var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
    var SSLContext = Java.use("javax.net.ssl.SSLContext");
    var TrustAll = Java.registerClass({
      name: "dev.mobius.TrustAllManager",
      implements: [X509TrustManager],
      methods: {
        checkClientTrusted: function (chain, authType) {},
        checkServerTrusted: function (chain, authType) {},
        getAcceptedIssuers: function () { return []; }
      }
    });
    SSLContext.init.overload("[Ljavax.net.ssl.KeyManager;", "[Ljavax.net.ssl.TrustManager;", "java.security.SecureRandom").implementation = function (km, tm, sr) {
      console.log("[SSL-Bypass] SSLContext.init -> TrustAllManager");
      this.init(km, [TrustAll.$new()], sr);
    };
  } catch (e) {}

  // 3. OkHttp3 CertificatePinner
  try {
    var Pinner = Java.use("okhttp3.CertificatePinner");
    Pinner.check.overload("java.lang.String", "java.util.List").implementation = function (host, certs) {
      console.log("[SSL-Bypass] OkHttp3 CertificatePinner.check -> " + host);
    };
    Pinner["check$okhttp"].implementation = function (host, fn) {
      console.log("[SSL-Bypass] OkHttp3 check$okhttp -> " + host);
    };
  } catch (e) {}

  // 4. WebViewClient.onReceivedSslError
  try {
    var WebViewClient = Java.use("android.webkit.WebViewClient");
    WebViewClient.onReceivedSslError.implementation = function (view, handler, error) {
      console.log("[SSL-Bypass] WebViewClient.onReceivedSslError -> proceed()");
      handler.proceed();
    };
  } catch (e) {}

  console.log("[Mobius] SSL Pinning Bypass active.");
});
`,
  },
  {
    id: "android-root-bypass",
    platform: "android",
    name: "Android Root / Magisk / 调试检测绕过",
    category: "环境对抗",
    summary: "拦截常见 su/Magisk 路径检查、Build.TAGS test-keys、Debug.isDebuggerConnected 与 Runtime.exec。",
    fileName: "mobius_android_root_bypass",
    code: `// Mobius Device Lab - Android Root & Anti-Debug Bypass
Java.perform(function () {
  var blockedPaths = ["/su", "magisk", "supersu", "busybox", "xposed", "frida", "edxposed", "lsposed"];

  try {
    var File = Java.use("java.io.File");
    File.exists.implementation = function () {
      var p = (this.getAbsolutePath() || "").toLowerCase();
      for (var i = 0; i < blockedPaths.length; i++) {
        if (p.indexOf(blockedPaths[i]) !== -1) {
          console.log("[Root-Bypass] File.exists(" + p + ") -> false");
          return false;
        }
      }
      return this.exists();
    };
  } catch (e) {}

  try {
    var Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function () { return false; };
  } catch (e) {}

  try {
    var SystemProperties = Java.use("android.os.SystemProperties");
    SystemProperties.get.overload("java.lang.String").implementation = function (key) {
      if (key === "ro.debuggable") return "0";
      if (key === "ro.secure") return "1";
      if (key === "ro.build.tags") return "release-keys";
      return this.get(key);
    };
  } catch (e) {}

  try {
    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exec.overload("java.lang.String").implementation = function (cmd) {
      if (/\\b(su|which|magisk)\\b/i.test(cmd)) {
        console.log("[Root-Bypass] Blocked Runtime.exec: " + cmd);
        throw Java.use("java.io.IOException").$new("Permission denied");
      }
      return this.exec(cmd);
    };
  } catch (e) {}

  console.log("[Mobius] Root & Anti-Debug Bypass active.");
});
`,
  },
  {
    id: "android-crypto-trace",
    platform: "android",
    name: "Android 加解密算法自吐 (AES/RSA/HMAC)",
    category: "算法自吐",
    summary: "Hook SecretKeySpec、IvParameterSpec、Cipher.doFinal、Mac 与 MessageDigest，实时打印密钥、IV、明文和密文。",
    fileName: "mobius_android_crypto_trace",
    code: `// Mobius Device Lab - Android Crypto Auto-Dump
Java.perform(function () {
  var Base64 = Java.use("android.util.Base64");
  function toHex(bytes) {
    if (!bytes) return "";
    var out = [];
    for (var i = 0; i < Math.min(bytes.length, 128); i++) {
      out.push(((bytes[i] & 0xff) < 16 ? "0" : "") + (bytes[i] & 0xff).toString(16));
    }
    return out.join("");
  }
  function toUtf8(bytes) {
    if (!bytes) return "";
    try { return Java.use("java.lang.String").$new(bytes, "UTF-8").toString().slice(0, 200); }
    catch (e) { return "<binary>"; }
  }

  var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
  SecretKeySpec.$init.overload("[B", "java.lang.String").implementation = function (key, algo) {
    console.log("[Crypto][Key] algo=" + algo + " hex=" + toHex(key) + " utf8=" + toUtf8(key));
    return this.$init(key, algo);
  };

  var IvParameterSpec = Java.use("javax.crypto.spec.IvParameterSpec");
  IvParameterSpec.$init.overload("[B").implementation = function (iv) {
    console.log("[Crypto][IV] hex=" + toHex(iv) + " utf8=" + toUtf8(iv));
    return this.$init(iv);
  };

  var Cipher = Java.use("javax.crypto.Cipher");
  Cipher.doFinal.overload("[B").implementation = function (input) {
    var out = this.doFinal(input);
    console.log("[Crypto][Cipher] " + this.getAlgorithm()
      + "\\n  IN(utf8): " + toUtf8(input)
      + "\\n  OUT(b64): " + Base64.encodeToString(out, 2));
    return out;
  };

  var Mac = Java.use("javax.crypto.Mac");
  Mac.doFinal.overload("[B").implementation = function (input) {
    var out = this.doFinal(input);
    console.log("[Crypto][HMAC] " + this.getAlgorithm() + " in=" + toUtf8(input) + " out=" + toHex(out));
    return out;
  };

  console.log("[Mobius] Crypto Auto-Dump active.");
});
`,
  },
  {
    id: "android-okhttp-dump",
    platform: "android",
    name: "Android OkHttp / URL 请求明文自吐",
    category: "流量直出",
    summary: "免证书、免代理直接拦截 OkHttp3 RealCall 与 HttpURLConnection，打印完整请求 URL 与 Header。",
    fileName: "mobius_android_okhttp_dump",
    code: `// Mobius Device Lab - Android OkHttp / HTTP Plaintext Sniffer
Java.perform(function () {
  try {
    var OkHttpClient = Java.use("okhttp3.OkHttpClient");
    OkHttpClient.newCall.implementation = function (req) {
      try {
        console.log("[HTTP][OkHttp] " + req.method() + " " + req.url().toString());
        console.log("  Headers:\\n" + req.headers().toString());
      } catch (e) {}
      return this.newCall(req);
    };
  } catch (e) {
    console.log("[Mobius] okhttp3.OkHttpClient not found, falling back to URL.");
  }

  try {
    var URL = Java.use("java.net.URL");
    URL.openConnection.overload().implementation = function () {
      console.log("[HTTP][URL] " + this.toString());
      return this.openConnection();
    };
  } catch (e) {}

  console.log("[Mobius] HTTP Plaintext Sniffer active.");
});
`,
  },
  {
    id: "android-storage-audit",
    platform: "android",
    name: "Android 敏感存储 & WebView 行为追踪",
    category: "数据合规",
    summary: "追踪 SharedPreferences 写入、SQLite 执行、WebView loadUrl/addJavascriptInterface 及 Intent 跳转。",
    fileName: "mobius_android_storage_webview",
    code: `// Mobius Device Lab - Storage, WebView & Intent Audit Tracer
Java.perform(function () {
  try {
    var Editor = Java.use("android.app.SharedPreferencesImpl$EditorImpl");
    Editor.putString.implementation = function (k, v) {
      console.log("[Prefs] putString(" + k + " = " + v + ")");
      return this.putString(k, v);
    };
  } catch (e) {}

  try {
    var WebView = Java.use("android.webkit.WebView");
    WebView.loadUrl.overload("java.lang.String").implementation = function (url) {
      console.log("[WebView] loadUrl -> " + url);
      return this.loadUrl(url);
    };
    WebView.addJavascriptInterface.implementation = function (obj, name) {
      console.log("[WebView] addJavascriptInterface -> " + name + " (" + obj.$className + ")");
      return this.addJavascriptInterface(obj, name);
    };
  } catch (e) {}

  try {
    var Activity = Java.use("android.app.Activity");
    Activity.startActivity.overload("android.content.Intent").implementation = function (intent) {
      console.log("[Intent] startActivity -> " + intent.toUri(1));
      return this.startActivity(intent);
    };
  } catch (e) {}

  console.log("[Mobius] Storage & WebView Tracer active.");
});
`,
  },
  {
    id: "ios-ssl-jb-bypass",
    platform: "ios",
    name: "iOS SSL Pinning & 越狱检测绕过",
    category: "iOS 绕过",
    summary: "Hook SecTrustEvaluateWithError 及 NSFileManager fileExistsAtPath，绕过常见 iOS 证书锁定与 Cydia/Sileo 检测。",
    fileName: "mobius_ios_ssl_jb_bypass",
    code: `// Mobius Device Lab - iOS SSL Pinning & Jailbreak Bypass
if (ObjC.available) {
  console.log("[Mobius] Installing iOS SSL & Jailbreak Bypass...");

  var jbPaths = ["/Applications/Cydia.app", "/Applications/Sileo.app", "/usr/sbin/sshd", "/bin/bash", "/etc/apt", "/private/var/lib/apt", "/var/jb"];
  var NSFileManager = ObjC.classes.NSFileManager;
  if (NSFileManager && NSFileManager["- fileExistsAtPath:"]) {
    Interceptor.attach(NSFileManager["- fileExistsAtPath:"].implementation, {
      onEnter: function (args) {
        this.path = ObjC.Object(args[2]).toString();
      },
      onLeave: function (retval) {
        for (var i = 0; i < jbPaths.length; i++) {
          if (this.path.indexOf(jbPaths[i]) !== -1) {
            console.log("[iOS-JB] Hiding path: " + this.path);
            retval.replace(ptr(0));
            break;
          }
        }
      }
    });
  }

  var secTrustEval = Module.findExportByName("Security", "SecTrustEvaluateWithError");
  if (secTrustEval) {
    Interceptor.replace(secTrustEval, new NativeCallback(function (trust, errPtr) {
      if (!errPtr.isNull()) errPtr.writePointer(NULL);
      console.log("[iOS-SSL] SecTrustEvaluateWithError -> true");
      return 1;
    }, "bool", ["pointer", "pointer"]));
  }
  console.log("[Mobius] iOS Bypass active.");
}
`,
  },
];

export function generateFridaMethodHook(className: string, methodName?: string): string {
  const safeClass = className.replace(/"/g, '\\"');
  if (!methodName) {
    return `// Mobius Generated Class Inspector: ${className}
Java.perform(function () {
  var Target = Java.use("${safeClass}");
  Target.class.getDeclaredMethods().forEach(function (m) {
    console.log("[Method] " + m.toString());
  });
});
`;
  }
  const safeMethod = methodName.replace(/"/g, '\\"');
  return `// Mobius Generated Hook: ${className}.${methodName}
Java.perform(function () {
  var Target = Java.use("${safeClass}");
  var overloads = Target["${safeMethod}"].overloads;
  overloads.forEach(function (ov) {
    ov.implementation = function () {
      console.log("[Hook] ${safeClass}.${safeMethod} args=" + JSON.stringify(Array.prototype.slice.call(arguments)));
      var ret = ov.apply(this, arguments);
      console.log("[Hook] ${safeClass}.${safeMethod} ret=" + ret);
      return ret;
    };
  });
});
`;
}
