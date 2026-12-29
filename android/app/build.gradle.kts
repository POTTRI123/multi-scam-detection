plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("com.google.devtools.ksp")
    id("com.google.gms.google-services")
}

android {
    namespace = "com.example.multispamdetector"
    compileSdk = 36

    val backendAddress = providers.gradleProperty("SCAM_BACKEND_URL").orElse("").get()
    require(!backendAddress.contains('"') && !backendAddress.contains('\\') &&
        !backendAddress.contains('\r') && !backendAddress.contains('\n')) {
        "Invalid SCAM_BACKEND_URL"
    }

    val gmailWebClient = providers.gradleProperty("SCAM_GMAIL_WEB_CLIENT_ID").orElse("").get()
    require(gmailWebClient.isEmpty() ||
        gmailWebClient.matches(Regex("[A-Za-z0-9_-]+[.]apps[.]googleusercontent[.]com"))) {
        "SCAM_GMAIL_WEB_CLIENT_ID must be a Google OAuth web client ID"
    }

    defaultConfig {
        buildConfigField("String", "GMAIL_WEB_CLIENT_ID", "\"$gmailWebClient\"")
        buildConfigField("String", "BACKEND_BASE_URL", "\"$backendAddress\"")
        applicationId = "com.example.multispamdetector"
        minSdk = 24
        targetSdk = 36
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        versionCode = 1
        versionName = "1.0"
    }

    val uploadSigning = listOf(
        "SCAM_UPLOAD_KEYSTORE", "SCAM_UPLOAD_STORE_PASSWORD",
        "SCAM_UPLOAD_KEY_ALIAS", "SCAM_UPLOAD_KEY_PASSWORD"
    ).map { providers.environmentVariable(it).orNull }
    val hasUploadSigning = uploadSigning.all { !it.isNullOrBlank() }
    require(uploadSigning.all { it.isNullOrBlank() } || hasUploadSigning) {
        "Set all four SCAM_UPLOAD_* environment variables to sign a release."
    }

    signingConfigs {
        if (hasUploadSigning) {
            create("upload") {
                storeFile = file(requireNotNull(uploadSigning[0]))
                storePassword = uploadSigning[1]
                keyAlias = uploadSigning[2]
                keyPassword = uploadSigning[3]
            }
        }
    }

    buildTypes {
        debug {
            manifestPlaceholders["scamCleartext"] = "true"
        }

        release {
            manifestPlaceholders["scamCleartext"] = "false"
            isMinifyEnabled = false
            if (hasUploadSigning) signingConfig = signingConfigs.getByName("upload")

            proguardFiles(
                getDefaultProguardFile(
                    "proguard-android-optimize.txt"
                ),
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

        packaging {
            resources {
                excludes += "/META-INF/DEPENDENCIES"
            }
        }
    }
}

dependencies {
    implementation("androidx.work:work-runtime-ktx:2.11.0")
    implementation("androidx.room:room-runtime:2.8.4")
    ksp("androidx.room:room-compiler:2.8.4")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.work:work-testing:2.11.0")

    // ==============================
    // AndroidX
    // ==============================

    implementation("androidx.core:core-ktx:1.17.0")

    implementation(
        "androidx.lifecycle:lifecycle-runtime-ktx:2.9.2"
    )

    implementation(
        "androidx.activity:activity-compose:1.10.1"
    )

    // ==============================
    // Jetpack Compose
    // ==============================

    implementation(
        platform(
            "androidx.compose:compose-bom:2025.08.01"
        )
    )

    implementation("androidx.compose.ui:ui")

    implementation(
        "androidx.compose.ui:ui-tooling-preview"
    )

    implementation(
        "androidx.compose.material3:material3"
    )

    implementation(
        "androidx.compose.material:material-icons-extended"
    )

    implementation(
        "androidx.lifecycle:lifecycle-viewmodel-compose:2.9.2"
    )

    // ==============================
    // OkHttp - Flask Backend
    // ==============================

    implementation(
        "com.squareup.okhttp3:okhttp:4.12.0"
    )

    // ==============================
    // Kotlin Coroutines
    // ==============================

    implementation(
        "org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2"
    )

    // ==============================
    // Firebase
    // ==============================

    implementation(
        platform(
            "com.google.firebase:firebase-bom:34.2.0"
        )
    )

    implementation(
        "com.google.firebase:firebase-firestore"
    )

    // ==============================
    // Google Sign-In
    // ==============================

    implementation(
        "com.google.android.gms:play-services-auth:21.4.0"
    )

    // ==============================
    // Google HTTP Client
    // ==============================

    implementation(
        "com.google.http-client:google-http-client-android:1.47.0"
    )

    // ==============================
    // Google API Client
    // ==============================

    implementation(
        "com.google.api-client:google-api-client-android:2.8.1"
    )

    // ==============================
    // Google OAuth Client
    // ==============================

    implementation(
        "com.google.oauth-client:google-oauth-client-jetty:1.39.0"
    )

    // ==============================
    // Debug
    // ==============================

    debugImplementation(
        "androidx.compose.ui:ui-tooling"
    )
}