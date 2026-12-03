# Rules for R8 / ProGuard - EsseAPPouSITEseguro

# Preserve model classes, status types, and analysis result structures
-keep class br.com.esseappsiteeseguro.app.model.** { *; }

# Preserve online sources checker, listeners, and analyzer classes
-keep class br.com.esseappsiteeseguro.app.analyzer.OnlineSourcesChecker { *; }
-keep class br.com.esseappsiteeseguro.app.analyzer.OnlineSourcesChecker$* { *; }
-keep class br.com.esseappsiteeseguro.app.analyzer.ApkAnalyzer { *; }
-keep class br.com.esseappsiteeseguro.app.analyzer.UrlAnalyzer { *; }

# Preserve BuildConfig fields
-keep class br.com.esseappsiteeseguro.app.BuildConfig { *; }

# Attributes required for reflection and annotations
-keepattributes Signature, InnerClasses, EnclosingMethod

# Strip Android Log calls in release builds if any exist
-assumenosideeffects class android.util.Log {
    public static *** d(...);
    public static *** v(...);
    public static *** i(...);
    public static *** w(...);
    public static *** e(...);
}
