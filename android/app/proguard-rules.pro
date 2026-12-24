# Preserve generic signatures and annotations used by lifecycle and generated
# ViewBinding integrations while allowing application code to be optimized.
-keepattributes Signature,RuntimeVisibleAnnotations,AnnotationDefault,InnerClasses,EnclosingMethod

# Android creates the launcher activity from the manifest; this explicit rule
# also protects its ViewModel factory constructor across aggressive releases.
-keep class com.astrix.rangelink.MainActivity { public <init>(); }
