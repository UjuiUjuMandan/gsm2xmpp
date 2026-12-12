plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.callagent.gateway"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.callagent.gateway"
        minSdk = 26
        targetSdk = 34
        versionCode = 462
        versionName = "1.4.21-jingle1"
    }

    // A release build is signed with the same debug key the debug build uses.
    // That is deliberate: it keeps the signature identical, so a release APK can
    // replace a debug one inside the Magisk module without PackageManager
    // rejecting it for a signature mismatch.  The point of building release here
    // is not secrecy, it is `debuggable=false` — ART compiles a debuggable app in
    // a deoptimizable mode with much weaker inlining, which costs real CPU in the
    // per-frame audio loops.
    signingConfigs {
        create("shared") {
            storeFile = file(System.getProperty("user.home") + "/.android/debug.keystore")
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName("shared")
        }
    }

    buildFeatures {
        buildConfig = true
    }

    packaging {
        resources {
            // Every bouncycastle jar carries the same OSGi manifest and
            // notices; four copies in one APK is four conflicts.
            excludes += setOf(
                "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
                "META-INF/versions/*/OSGI-INF/MANIFEST.MF",
                "META-INF/*.md",
                "META-INF/*.txt",
                "META-INF/BCprov.DSA",
                "META-INF/BCprov.SF",
                "META-INF/BCprov-signature.txt"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }

    kotlinOptions {
        jvmTarget = "1.8"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.appcompat:appcompat:1.6.1")
    implementation("com.google.android.material:material:1.11.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    // OMEMO (XEP-0384, Conversations dialect): the Signal protocol primitives.
    // Same artifact and version Conversations itself builds against, so the
    // wire format matches by construction.
    implementation("org.whispersystems:signal-protocol-java:2.6.2")
    // DTLS-SRTP for Jingle calls (XEP-0320): the modern lightweight TLS
    // stack lives in bctls since BC moved it out of bcprov's legacy
    // crypto.tls (verified empty in 1.78 — that package is one orphan
    // class now).  TlsSRTPUtils carries the use_srtp handshake extension
    // and TlsContext.exportKeyingMaterial implements RFC 5705, which is
    // exactly how RFC 5764 §4.2 says SRTP keys are derived — no need to
    // touch the master secret at all.
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    implementation("org.bouncycastle:bctls-jdk18on:1.78.1")
    // The X.509 builder and content signer for the gateway's persistent
    // DTLS identity live in bcpkix; bctls alone cannot mint a certificate.
    implementation("org.bouncycastle:bcpkix-jdk18on:1.78.1")
    // Opus for Jingle calls.  A modern libwebrtc — the engine behind the
    // owner's Conversations — offers no G.722 or PCMA at all, only opus,
    // so opus is the only codec an XMPP call can be made in.  Concentus
    // is the portable pure-Java port of libopus 1.1.2 (fixed-point, no
    // NDK): an 8 kHz mono encode of a 20 ms frame takes under a
    // millisecond even in interpreted form, and the decoder accepts
    // 48 kHz stereo packets directly, resampling and downmixing on the
    // way to 8 kHz PCM — exactly the bridge's native rate.
    implementation("io.github.jaredmdobson:concentus:1.0.1")
    testImplementation("junit:junit:4.13.2")
    // Real org.json for JVM unit tests (android.jar only has stubs).
    testImplementation("org.json:json:20231013")
}
