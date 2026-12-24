import java.security.KeyFactory
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Properties

plugins {
    id("com.android.application")
}

val protocolRoot = rootProject.layout.projectDirectory.dir("../protocol")
val protocolGenerator = rootProject.layout.projectDirectory.file("../tools/protocol_codegen.py")
val releaseInputKeys = setOf(
    "RANGELINK_MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64",
    "RANGELINK_PRODUCT_CA_DER_BASE64",
    "RANGELINK_ANDROID_VERSION_CODE",
    "RANGELINK_ANDROID_VERSION_NAME",
)
val releaseInputs = Properties().apply {
    providers.gradleProperty("RANGELINK_RELEASE_INPUTS_FILE").orNull?.let { path ->
        file(path).inputStream().use { load(it) }
        require(stringPropertyNames() == releaseInputKeys) {
            "Release inputs must contain exactly the four public trust/version properties"
        }
    }
}
fun releaseInput(name: String) = providers.provider {
    val direct = providers.gradleProperty(name).orNull
    val prepared = releaseInputs.getProperty(name)
    require(direct == null || prepared == null || direct == prepared) {
        "Prepared release input conflicts with project property: $name"
    }
    direct ?: prepared ?: ""
}
val manufacturerClaimPublicKeyBase64 = releaseInput(
    "RANGELINK_MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64",
)
val productCaDerBase64 = releaseInput(
    "RANGELINK_PRODUCT_CA_DER_BASE64",
)
// Validate before interpolating values into generated Java, including debug
// builds. Empty anchors remain allowed for unprovisioned local unit tests.
for (encoded in listOf(manufacturerClaimPublicKeyBase64.get(), productCaDerBase64.get())) {
    require(encoded.isEmpty() || (encoded.matches(Regex("[A-Za-z0-9+/]+={0,2}")) && encoded.length % 4 == 0)) {
        "Trust input must be canonical padded standard Base64"
    }
}
val releaseVersionCode = releaseInput("RANGELINK_ANDROID_VERSION_CODE").get()
val releaseVersionName = releaseInput("RANGELINK_ANDROID_VERSION_NAME").get()
require(releaseVersionCode.isEmpty() == releaseVersionName.isEmpty()) {
    "Android release versionCode and versionName must be supplied together"
}
require(releaseVersionCode.isEmpty() || (releaseVersionCode.matches(Regex("[1-9][0-9]*")) &&
    (releaseVersionCode.toLongOrNull() ?: 0L) in 1L..2100000000L)) { "Invalid Android release versionCode" }
require(releaseVersionName.isEmpty() || releaseVersionName.matches(Regex("[0-9]+\\.[0-9]+\\.[0-9]+(?:-[A-Za-z0-9.-]+)?"))) {
    "Invalid Android release versionName"
}

val validateProductionTrustAnchors = tasks.register("validateProductionTrustAnchors") {
    group = "verification"
    description = "Validates the production manufacturer-claim key and product CA."
    doLast {
        fun strictBase64(name: String, encoded: String): ByteArray {
            require(encoded.matches(Regex("[A-Za-z0-9+/]+={0,2}")) && encoded.length % 4 == 0) {
                "$name must be canonical padded standard Base64"
            }
            return runCatching { Base64.getDecoder().decode(encoded) }
                .getOrElse { throw GradleException("$name is invalid Base64", it) }
                .also { require(it.isNotEmpty()) { "$name must not decode to empty bytes" } }
        }

        val claimDer = strictBase64(
            "RANGELINK_MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64",
            manufacturerClaimPublicKeyBase64.get(),
        )
        val claimKey = runCatching {
            KeyFactory.getInstance("EC").generatePublic(
                X509EncodedKeySpec(claimDer),
            ) as ECPublicKey
        }.getOrElse { throw GradleException("Manufacturer claim key must be DER P-256 SPKI", it) }
        require(claimKey.params.curve.field.fieldSize == 256) {
            "Manufacturer claim key must use P-256"
        }

        val caDer = strictBase64(
            "RANGELINK_PRODUCT_CA_DER_BASE64",
            productCaDerBase64.get(),
        )
        val ca = runCatching {
            CertificateFactory.getInstance("X.509")
                .generateCertificate(caDer.inputStream()) as X509Certificate
        }.getOrElse { throw GradleException("Product CA must be one DER X.509 certificate", it) }
        runCatching { ca.checkValidity() }
            .getOrElse { throw GradleException("Product CA is not currently valid", it) }
        val caKey = ca.publicKey as? ECPublicKey
            ?: throw GradleException("Product CA key must be EC P-256")
        require(caKey.params.curve.field.fieldSize == 256 && ca.basicConstraints >= 0) {
            "Product CA must be a P-256 CA certificate"
        }
        val usage = ca.keyUsage
        require(usage != null && usage.size > 5 && usage[5]) {
            "Product CA keyUsage must include keyCertSign"
        }
        require(!MessageDigest.isEqual(claimKey.encoded, caKey.encoded)) {
            "Manufacturer claim authority must be distinct from the product CA"
        }
    }
}

val validateProductionVersion = tasks.register("validateProductionVersion") {
    group = "verification"
    description = "Requires an explicit version for production release artifacts."
    doLast {
        require(releaseVersionCode.isNotEmpty() && releaseVersionName.isNotEmpty()) {
            "Production release requires explicit RANGELINK_ANDROID_VERSION_CODE and RANGELINK_ANDROID_VERSION_NAME"
        }
    }
}

val verifyProtocolCodegen by tasks.registering(Exec::class) {
    group = "verification"
    description = "Verifies the frozen protocol registry and generated language bindings."
    workingDir(rootProject.layout.projectDirectory.dir("..").asFile)
    commandLine("python3", protocolGenerator.asFile.absolutePath, "--check")
    inputs.file(protocolRoot.file("contract.json"))
    inputs.file(protocolGenerator)
    inputs.dir(protocolRoot.dir("generated/kotlin-v2"))
}

java {
    toolchain {
        // Java 25 is the newest LTS JDK. Android bytecode remains at the
        // officially supported Java 17 level in compileOptions below.
        languageVersion = JavaLanguageVersion.of(25)
    }
}

android {
    namespace = "com.astrix.rangelink"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.astrix.rangelink"
        minSdk = 31
        targetSdk = 37
        versionCode = 1
        versionName = "1.0.0"
        buildConfigField(
            "String",
            "MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64",
            "\"${manufacturerClaimPublicKeyBase64.get()}\"",
        )
        buildConfigField(
            "String",
            "PRODUCT_CA_DER_BASE64",
            "\"${productCaDerBase64.get()}\"",
        )
        buildConfigField("boolean", "INTEGRATION_BUILD", "false")

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        testInstrumentationRunnerArguments["clearPackageData"] = "true"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    flavorDimensions += "mode"
    productFlavors {
        create("production") {
            dimension = "mode"
            if (releaseVersionCode.isNotEmpty()) {
                versionCode = releaseVersionCode.toInt()
                versionName = releaseVersionName
            }
            buildConfigField("boolean", "DIAGNOSTICS_ENABLED", "false")
        }
        create("diagnostic") {
            dimension = "mode"
            applicationIdSuffix = ".diagnostic"
            versionNameSuffix = "-diagnostic"
            buildConfigField("boolean", "DIAGNOSTICS_ENABLED", "true")
        }
        create("integration") {
            dimension = "mode"
            applicationIdSuffix = ".integration"
            versionNameSuffix = "-integration-test-only"
            buildConfigField("boolean", "DIAGNOSTICS_ENABLED", "false")
            buildConfigField("boolean", "INTEGRATION_BUILD", "true")
        }
    }

    buildFeatures {
        buildConfig = true
        viewBinding = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        getByName("main").kotlin.srcDir(protocolRoot.dir("generated/kotlin-v2"))
        // The integration app deliberately has production diagnostics behavior:
        // its test-only status is visible, but legacy/manual diagnostic bypasses
        // remain unavailable.
        getByName("integration").kotlin.srcDir("src/production/java")
    }

    testOptions {
        // Run every device test in a fresh Instrumentation process and clear
        // its app data afterwards. UI tests must not depend on method order or
        // state left by a previous manual/test installation.
        execution = "ANDROIDX_TEST_ORCHESTRATOR"
    }

}

tasks.configureEach {
    if (name.startsWith("compile") || name.startsWith("lint") || name.startsWith("assemble")) {
        dependsOn(verifyProtocolCodegen)
    }
    if ((name.contains("ProductionRelease") || name.contains("Integration")) &&
        (name.startsWith("assemble") || name.startsWith("bundle") || name.startsWith("package"))
    ) {
        dependsOn(validateProductionTrustAnchors)
    }
    if (name.contains("ProductionRelease") &&
        (name.startsWith("assemble") || name.startsWith("bundle") || name.startsWith("package"))
    ) {
        dependsOn(validateProductionVersion)
    }
}

kotlin {
    compilerOptions {
        languageVersion = org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_4
        apiVersion = org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_4
    }
}

dependencies {
    implementation("androidx.activity:activity-ktx:1.13.0")
    implementation("androidx.appcompat:appcompat:1.8.0")
    implementation("androidx.core:core-ktx:1.19.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.11.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.11.0")
    implementation("androidx.core.uwb:uwb:1.0.0")
    implementation("com.google.android.gms:play-services-code-scanner:16.1.0")
    implementation("com.google.android.material:material:1.14.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")

    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:core-ktx:1.7.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.7.0")
    androidTestUtil("androidx.test:orchestrator:1.6.1")
}
