import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.library)
}

abstract class BuildWorkspaceLibrary : Exec() {
    @get:OutputDirectory
    abstract val jniLibs: DirectoryProperty
}

val buildAndroidWorkspace = tasks.register<BuildWorkspaceLibrary>("buildAndroidWorkspace") {
    mustRunAfter(":buildHostWorkspace")
    jniLibs.set(layout.buildDirectory.dir("generated/workspace-jni"))
    outputs.upToDateWhen { false } // mcpp tracks the C++ module graph and toolchain.
    commandLine("bash", rootProject.file("../scripts/build-android-workspace.sh"), "android",
        jniLibs.get().dir("arm64-v8a").asFile)
}

androidComponents.onVariants { variant ->
    variant.sources.jniLibs?.addGeneratedSourceDirectory(buildAndroidWorkspace, BuildWorkspaceLibrary::jniLibs)
}

android {
    namespace = "org.nexus.android.bridge"
    compileSdk {
        version = release(37) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        minSdk = 29
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.coroutines.android)

    testImplementation(libs.junit)
    testImplementation(libs.org.json)
}
