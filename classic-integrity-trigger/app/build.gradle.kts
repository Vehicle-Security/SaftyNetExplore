plugins {
    id("com.android.application")
}

android {
    namespace = "dev.codex.integrityclassic"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.codex.integrityclassic"
        minSdk = 23
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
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
}

dependencies {
    implementation("com.google.android.play:integrity:1.6.0")
}
