plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.kmp.library)
    alias(libs.plugins.compose.multiplatform)
    alias(libs.plugins.compose.compiler)
    alias(libs.plugins.kotlin.serialization)
}

kotlin {
    compilerOptions {
        optIn.add("kotlin.uuid.ExperimentalUuidApi")
        optIn.add("kotlin.time.ExperimentalTime")
        optIn.add("kotlin.concurrent.atomics.ExperimentalAtomicApi")
        optIn.add("androidx.compose.ui.ExperimentalComposeUiApi")
        optIn.add("kotlin.io.encoding.ExperimentalEncodingApi")
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }

    android {
        // Not the app's namespace: androidApp keeps to.schauer.schautrack (its R,
        // BuildConfig and MainActivity stay where installed apps expect them).
        namespace = "to.schauer.schautrack.shared"
        // As androidApp: Compose 1.13.1 needs API 37.1+ (CheckAarMetadata).
        compileSdk { version = release(37) { minorApiLevel = 2 } }
        minSdk = 24
        // Compose resources (strings, fonts) are packaged as Android assets.
        androidResources { enable = true }
        // The app module compiles for Java 17; inline functions from here must match.
        compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
        // commonTest on the JVM too (testAndroidHostTest), so the same vectors pin both platforms.
        withHostTest {}
    }

    // `shared`: the Swift host names one symbol out of it, MainViewControllerKt.MainViewController().
    // Static, as the Compose Multiplatform template ships: no embed-and-sign phase needed.
    listOf(iosArm64(), iosSimulatorArm64()).forEach { target ->
        target.binaries.framework {
            baseName = "shared"
            isStatic = true
        }
    }

    sourceSets {
        commonMain.dependencies {
            implementation(libs.compose.runtime)
            implementation(libs.compose.foundation)
            api(libs.compose.material3)
            api(libs.compose.ui)
            api(libs.compose.components.resources)
            implementation(libs.compose.ui.backhandler)
            api(libs.jb.lifecycle.viewmodel.compose)
            api(libs.jb.lifecycle.runtime.compose)
            api(libs.jb.lifecycle.viewmodel.savedstate)
            api(libs.kotlinx.coroutines.core)
            api(libs.kotlinx.serialization.json)
            api(libs.kotlinx.datetime)
            api(libs.ktor.client.core)
            implementation(libs.qrcode.kotlin)
        }
        androidMain.dependencies {
            // The Android Compose versions stay what the parity app shipped with.
            implementation(project.dependencies.platform(libs.androidx.compose.bom))
            api(libs.ktor.client.okhttp)
            api(libs.okhttp)
            implementation(libs.androidx.core.ktx)
            implementation(libs.androidx.appcompat)
            implementation(libs.androidx.activity.compose)
            implementation(libs.androidx.credentials)
            implementation(libs.androidx.browser)
            implementation(libs.androidx.camera.camera2)
            implementation(libs.androidx.camera.lifecycle)
            implementation(libs.androidx.camera.view)
            implementation(libs.zxing.core)
            implementation(libs.kotlinx.coroutines.android)
        }
        iosMain.dependencies {
            implementation(libs.ktor.client.darwin)
        }
        commonTest.dependencies {
            implementation(libs.kotlin.test)
            implementation(libs.kotlinx.coroutines.test)
            implementation(libs.ktor.client.mock)
        }
    }
}

compose.resources {
    publicResClass = true
    packageOfResClass = "to.schauer.schautrack.resources"
    generateResClass = always
}
