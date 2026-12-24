plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "house.sparekey"
    compileSdk = 35
    defaultConfig {
        applicationId = "house.sparekey"
        minSdk = 28
        targetSdk = 35
        versionCode = (System.getenv("SPAREKEY_VERSION_CODE") ?: "1").toInt()
        versionName = System.getenv("SPAREKEY_VERSION_NAME") ?: "0.1.0"
    }
    // The permanent release key. Without it a release build stays unsigned on purpose:
    // Android can't update a device owner app signed with another key, short of a factory reset.
    signingConfigs {
        create("release") {
            val ks = System.getenv("SPAREKEY_KEYSTORE")
            if (!ks.isNullOrBlank()) {
                storeFile = file(ks)
                storePassword = System.getenv("SPAREKEY_KEYSTORE_PASSWORD")
                keyAlias = "sparekey"
                keyPassword = System.getenv("SPAREKEY_KEYSTORE_PASSWORD")
            }
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = false
            if (!System.getenv("SPAREKEY_KEYSTORE").isNullOrBlank()) signingConfig = signingConfigs.getByName("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { buildConfig = true }
    lint { disable += "ApplySharedPref" } // commit() on purpose: "already run" must be on disk before the PIN changes
}

// No libraries: only Android itself, so there is little to go wrong or keep up to date.
dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
