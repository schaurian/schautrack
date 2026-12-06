# Keep WebView JavaScript interface
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}

# Keep line numbers for crash reports
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# kotlinx.serialization: the library's consumer rules keep @Serializable classes'
# generated serializers; the API models also include generic classes (MacroSet<T>,
# MacroPatch<T>) and a custom-serialized Optional<T>, whose serializers are found
# through the companion at runtime, so keep those explicitly.
-keepclassmembers @kotlinx.serialization.Serializable class to.schauer.schautrack.data.model.** {
    *** Companion;
    kotlinx.serialization.KSerializer serializer(...);
}
-keep class to.schauer.schautrack.data.model.**$$serializer { *; }
-keep class to.schauer.schautrack.data.model.OptionalSerializer { *; }
