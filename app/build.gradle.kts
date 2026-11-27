import java.util.Properties

val localProperties = Properties()
val localPropertiesFile = rootProject.file("local.properties")
if (localPropertiesFile.exists()) {
    localPropertiesFile.inputStream().use { localProperties.load(it) }
}

val googleSafeBrowsingApiKey: String = localProperties.getProperty("GOOGLE_SAFE_BROWSING_API_KEY") ?: ""
val urlhausAuthKey: String = localProperties.getProperty("URLHAUS_AUTH_KEY") ?: ""

plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "br.com.esseappsiteeseguro.app"
    compileSdk {
        version = release(37)
    }

    buildFeatures {
        buildConfig = true
    }

    defaultConfig {
        applicationId = "br.com.esseappsiteeseguro.app"
        minSdk = 24
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        buildConfigField("String", "GOOGLE_SAFE_BROWSING_API_KEY", "\"$googleSafeBrowsingApiKey\"")
        buildConfigField("String", "URLHAUS_AUTH_KEY", "\"$urlhausAuthKey\"")
    }

    buildTypes {
        release {
            optimization {
                enable = true
                packageScope = setOf("androidx.**", "kotlin.**", "kotlinx.**")
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }
}

dependencies {
    implementation(libs.activity.ktx)
    implementation(libs.appcompat)
    implementation(libs.constraintlayout)
    implementation(libs.material)
    testImplementation(libs.junit)
    androidTestImplementation(libs.espresso.core)
    androidTestImplementation(libs.ext.junit)
}
