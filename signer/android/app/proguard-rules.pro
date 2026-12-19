# Prototype build only; release shrinking is disabled in app/build.gradle.kts.
# Keep JNI entry points if shrinking is ever enabled:
-keepclasseswithmembernames class com.kpwallet.signer.core.NativeCore {
    native <methods>;
}
