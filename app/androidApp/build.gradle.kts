import com.github.triplet.gradle.androidpublisher.ReleaseStatus
import com.github.triplet.gradle.androidpublisher.ResolutionStrategy
import java.io.StringReader
import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.play.publisher)
    alias(libs.plugins.compose.compiler)
    alias(libs.plugins.kotlin.serialization)
}

// Version name/code come from the committed app/version.properties, so a build of an
// android-v* tag (F-Droid builds from source, with no environment) carries that release's
// version. app/scripts/release_version.py bumps and checks it. VERSION_NAME /
// VERSION_CODE still override it: android-staging.yml versions the staging package itself.
val versionProps = Properties().apply {
    load(
        StringReader(
            providers.fileContents(rootProject.layout.projectDirectory.file("version.properties")).asText.get(),
        ),
    )
}
val resolvedVersionName: String = System.getenv("VERSION_NAME")
    ?: requireNotNull(versionProps.getProperty("versionName")) { "version.properties has no versionName" }
val resolvedVersionCode: Int = System.getenv("VERSION_CODE")?.toIntOrNull()
    ?: requireNotNull(versionProps.getProperty("versionCode")?.toIntOrNull()) { "version.properties has no integer versionCode" }

android {
    namespace = "to.schauer.schautrack"
    compileSdk = 37
    // Compose 1.13 needs the 37.1+ platform.
    compileSdkMinor = 2

    defaultConfig {
        minSdk = 24
        targetSdk = 36
        versionCode = resolvedVersionCode
        versionName = resolvedVersionName

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // No default server: there is no public hosted instance, so the login
        // screen starts empty and remembers what the user typed. Only the
        // staging flavor prefills its server.
        buildConfigField("String", "DEFAULT_SERVER", "\"\"")
    }

    flavorDimensions += "env"

    productFlavors {
        create("staging") {
            dimension = "env"
            applicationId = "to.schauer.schautrack.staging"
            versionNameSuffix = "-staging"
            buildConfigField("String", "DEFAULT_SERVER", "\"https://staging.schautrack.com\"")
        }

        create("prod") {
            dimension = "env"
            applicationId = "to.schauer.schautrack"
        }
    }

    signingConfigs {
        create("release") {
            val keystorePath = System.getenv("ANDROID_UPLOAD_KEYSTORE")
            val keystoreFile = keystorePath?.let { file(it) }
            if (keystoreFile?.exists() == true) {
                storeFile = keystoreFile
                storePassword = System.getenv("ANDROID_UPLOAD_KEYSTORE_PASS") ?: ""
                keyAlias = System.getenv("ANDROID_UPLOAD_KEY_ALIAS") ?: ""
                keyPassword = System.getenv("ANDROID_UPLOAD_KEY_PASS") ?: ""
            } else if (System.getenv("CI") != null) {
                // In CI without keystore - will fail at signing step with clear error
                storeFile = null
            } else {
                // Local development - use debug signing
                initWith(getByName("debug"))
            }
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            val release = signingConfigs.getByName("release")
            if (release.storeFile != null) {
                signingConfig = release
            }
        }
        getByName("debug") {
            isMinifyEnabled = false
            applicationIdSuffix = ".debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
        // java.time (kotlinx-datetime on the JVM) on minSdk 24.
        isCoreLibraryDesugaringEnabled = true
    }
    // No Google "Dependency Info" block: it is an encrypted dependency list in the APK
    // signing block (ID 0x504B4453) and in the AAB (BUNDLE-METADATA/.../dependencies.pb)
    // that only Google can read. F-Droid refuses an APK with an extra signing block, and
    // Play does not require it (it only feeds the Console's SDK insights).
    // app/scripts/check_dependency_info.py checks the built artefacts.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
    buildFeatures {
        buildConfig = true
        compose = true
    }
    testOptions {
        unitTests {
            // Robolectric needs the merged Android resources on the JVM classpath.
            isIncludeAndroidResources = true

            // Robolectric 4.17 boots an Android runtime whose
            // ApplicationSharedMemory.create() pokes at raw FileDescriptor
            // internals, and Robolectric's FileDescriptorInterceptor reaches
            // them through jdk.internal.access.SharedSecrets — which java.base
            // does not export to the unnamed module. Without this export every
            // test dies in setUpApplicationState with "Failed to interact with
            // raw FileDescriptor internals; perhaps JRE has changed?", so it is
            // a prerequisite of the 4.17 bump rather than a tuning knob.
            all {
                it.jvmArgs("--add-exports=java.base/jdk.internal.access=ALL-UNNAMED")
            }
        }
    }
}

// Rename APK outputs after assembly to match expected naming convention
androidComponents {
    onVariants(selector().all()) { variant ->
        val flavor = variant.flavorName
        val buildType = variant.buildType
        val taskName = "assemble" + variant.name.replaceFirstChar { it.uppercase() }
        tasks.configureEach {
            if (name == taskName) {
                doLast {
                    val apkDir = layout.buildDirectory.dir("outputs/apk/$flavor/$buildType").get().asFile
                    apkDir.listFiles()?.filter { it.name.endsWith(".apk") }?.forEach { apkFile ->
                        val baseName = "schautrack"
                        val newName = if (flavor == "prod" && buildType == "release") {
                            "$baseName-$resolvedVersionName.apk"
                        } else {
                            val versionName = if (flavor == "staging") "$resolvedVersionName-staging" else resolvedVersionName
                            "$baseName-$flavor-$buildType-$versionName.apk"
                        }
                        if (apkFile.name != newName) apkFile.renameTo(File(apkFile.parentFile, newName))
                    }
                }
            }
        }
    }
}

play {
    System.getenv("PLAY_SERVICE_ACCOUNT_JSON")?.let { serviceAccountCredentials.set(file(it)) }
    defaultToAppBundles.set(true)
    track.set(System.getenv("PLAY_TRACK") ?: "beta")

    System.getenv("PLAY_RELEASE_STATUS")?.lowercase()?.let { statusEnv ->
        releaseStatus.set(
            when (statusEnv) {
                "completed" -> ReleaseStatus.COMPLETED
                "draft" -> ReleaseStatus.DRAFT
                else -> ReleaseStatus.IN_PROGRESS
            },
        )
    }
    System.getenv("PLAY_USER_FRACTION")?.let { userFraction.set(it.toDouble()) }
    // Skip fetching existing version codes from Play: the code comes from app/version.properties,
    // and release_version.py check --release makes sure it is above the last release's.
    resolutionStrategy.set(ResolutionStrategy.IGNORE)
}

dependencies {
    implementation(project(":shared"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.google.material)
    implementation(libs.androidx.activity.ktx)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui.tooling.preview)
    debugImplementation(libs.androidx.compose.ui.tooling)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.okhttp)
    implementation(libs.zxing.core)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)
    coreLibraryDesugaring(libs.desugar.jdk.libs)

    testImplementation(libs.junit)
    testImplementation(libs.robolectric)
    testImplementation(libs.okhttp.mockwebserver)
    testImplementation(libs.kotlinx.coroutines.test)
    // Compose's test rule under Robolectric: it drives its own recomposer and frame
    // clock and finds popup and dialog roots (EntryRowMacrosTest opens both).
    testImplementation(platform(libs.androidx.compose.bom))
    testImplementation(libs.androidx.compose.ui.test.junit4)

    // Instrumented e2e flows (E2eBase and the lanes' *Flow classes).
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.test.uiautomator)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
}

// Robolectric's Android runtimes (android-all-instrumented), one per SDK the unit tests run on:
// the @Config(sdk = ...) levels in src/test plus targetSdk for every test without one. Left to
// itself Robolectric fetches them from Maven Central while the tests run, outside Gradle: no
// retry, no Gradle cache (only ~/.gradle is cached in CI, these landed in ~/.m2), so every App CI
// run downloaded several hundred MB mid-test, and a dropped connection failed whole test classes
// ("classMethod FAILED ... MavenArtifactFetcher ... IOException", 8 of 16 android job failures in
// 2026-12-11..25). Resolving them here puts them in the Gradle cache, and offline mode makes a
// test that asks for an SDK missing from this list fail at once instead of reaching the network.
// The versions are Robolectric 4.17's DefaultSdkProvider table; bump them with Robolectric.
// One detached configuration per jar: in a single configuration Gradle's conflict resolution
// would keep only the highest of these "versions" of the one module.
val robolectricRuntimes = listOf(
    "11-robolectric-6757853", // SDK 30
    "13-robolectric-9030017", // SDK 33
    "14-robolectric-10818077", // SDK 34
    "16-robolectric-13921718", // SDK 36 (targetSdk)
).map { version ->
    configurations.detachedConfiguration(
        dependencies.create("org.robolectric:android-all-instrumented:$version-i7"),
    ).apply { isTransitive = false }
}
val robolectricJars = tasks.register<Sync>("robolectricJars") {
    from(robolectricRuntimes)
    into(layout.buildDirectory.dir("robolectric-jars"))
}
tasks.withType<Test>().configureEach {
    dependsOn(robolectricJars)
    systemProperty("robolectric.offline", "true")
    systemProperty("robolectric.dependency.dir", robolectricJars.get().destinationDir.absolutePath)
}
