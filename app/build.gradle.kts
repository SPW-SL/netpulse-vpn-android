import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val libv2rayVersion = "v26.12.22"
val libv2rayFile = file("libs/libv2ray.aar")

val fetchLibv2ray by tasks.registering {
    description = "Downloads official AndroidLibXrayLite libv2ray.aar if not already present"
    outputs.file(libv2rayFile)
    onlyIf { !libv2rayFile.exists() || libv2rayFile.length() < 1_000_000L }
    doLast {
        libv2rayFile.parentFile.mkdirs()
        val url = "https://github.com/2dust/AndroidLibXrayLite/releases/download/$libv2rayVersion/libv2ray.aar"
        println("Downloading $url ...")
        URI(url).toURL().openStream().use { input ->
            Files.copy(input, libv2rayFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        println("Saved libv2ray.aar (${libv2rayFile.length()} bytes)")
    }
}

tasks.named("preBuild") {
    dependsOn(fetchLibv2ray)
}

android {
    namespace = "com.netpulse.vpn"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.netpulse.vpn"
        minSdk = 24
        targetSdk = 35
        versionCode = 102
        versionName = "1.0.2"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables {
            useSupportLibrary = true
        }
    }

    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86_64")
            isUniversalApk = true
        }
    }

    signingConfigs {
        create("communityRelease") {
            val ksPath = System.getenv("NETPULSE_KEYSTORE_PATH")
            val repoKs = file("keystore/netpulse-community.jks")
            if (!ksPath.isNullOrBlank() && file(ksPath).exists()) {
                storeFile = file(ksPath)
                storePassword = System.getenv("NETPULSE_KEYSTORE_PASSWORD") ?: "netpulse123"
                keyAlias = System.getenv("NETPULSE_KEY_ALIAS") ?: "netpulse"
                keyPassword = System.getenv("NETPULSE_KEY_PASSWORD") ?: "netpulse123"
            } else if (repoKs.exists()) {
                storeFile = repoKs
                storePassword = "netpulse123"
                keyAlias = "netpulse"
                keyPassword = "netpulse123"
            } else {
                val fallbackKs = layout.buildDirectory.file("signing/community-release.jks").get().asFile
                if (!fallbackKs.exists()) {
                    fallbackKs.parentFile.mkdirs()
                    ProcessBuilder(
                        "keytool", "-genkeypair", "-v",
                        "-keystore", fallbackKs.absolutePath,
                        "-storepass", "netpulse123",
                        "-keypass", "netpulse123",
                        "-alias", "netpulse",
                        "-keyalg", "RSA",
                        "-keysize", "2048",
                        "-validity", "10000",
                        "-dname", "CN=NetPulse VPN, O=OpenSource, C=LK"
                    ).inheritIO().start().waitFor()
                }
                storeFile = fallbackKs
                storePassword = "netpulse123"
                keyAlias = "netpulse"
                keyPassword = "netpulse123"
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            signingConfig = signingConfigs.getByName("communityRelease")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation(files("libs/libv2ray.aar"))

    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("com.google.code.gson:gson:2.11.0")
    implementation("com.google.zxing:core:3.5.3")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
