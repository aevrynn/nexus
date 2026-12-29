import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.security.MessageDigest
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "org.nexus.android"
    compileSdk {
        version = release(37) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "org.nexus.android"
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = providers.gradleProperty("nexusVersionName")
            .orElse(providers.environmentVariable("NEXUS_VERSION_NAME"))
            .getOrElse("0.1.0")

        ndk {
            abiFilters += listOf("arm64-v8a")
        }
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

    packaging {
        jniLibs {
            // Mandatory for Android 10+ W^X sidecar execution from applicationInfo.nativeLibraryDir.
            useLegacyPackaging = true
            // The installed executable must match the SHA-256 asset byte for byte.
            keepDebugSymbols += "**/libnxp.so"
        }
    }

    buildFeatures {
        compose = true
    }

    testOptions {
        screenshotTests.create("screenshotTest") {
            engineVersion = libs.versions.screenshotValidation.get()
            targetVariants.add("debug")

            dependencies {
                implementation(libs.androidx.compose.ui.tooling)
                implementation(libs.screenshot.validation.api)
            }
        }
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
    implementation(project(":core-bridge"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.runtime.retain)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.kotlinx.coroutines.android)
    debugImplementation(libs.androidx.compose.ui.tooling)
    testImplementation(libs.junit)
    testImplementation(libs.org.json)
}

abstract class SyncNexusCore : DefaultTask() {
    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val binary: RegularFileProperty

    @get:OutputDirectory
    abstract val jniLibs: DirectoryProperty

    @get:OutputDirectory
    abstract val assets: DirectoryProperty

    @TaskAction
    fun sync() {
        val outLib = jniLibs.get().file("arm64-v8a/libnxp.so").asFile
        val shaFile = assets.get().file("nxp.sha256").asFile
        val src = binary.orNull?.asFile
        if (src == null) {
            // A UI-only build must not inherit the previous build's client.
            Files.deleteIfExists(outLib.toPath())
            Files.deleteIfExists(shaFile.toPath())
            return
        }
        val bytes = src.readBytes()
        require(bytes.size >= 64) { "ELF binary too small: ${bytes.size}" }
        // Verify ELF magic \x7FELF, EI_CLASS=2 (64-bit), EI_DATA=1 (little-endian), e_machine=183 (EM_AARCH64)
        require(
            bytes[0] == 0x7F.toByte() &&
                bytes[1] == 'E'.code.toByte() &&
                bytes[2] == 'L'.code.toByte() &&
                bytes[3] == 'F'.code.toByte() &&
                bytes[4] == 2.toByte() &&
                bytes[5] == 1.toByte()
        ) { "Invalid 64-bit little-endian ELF header in ${src.name}" }
        val elf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        require(elf.getShort(16).toInt() == 3 && elf.getShort(18).toInt() == 183) {
            "Expected an ARM64 PIE executable"
        }
        val offset = elf.getLong(32)
        val stride = elf.getShort(54).toInt()
        val count = elf.getShort(56).toInt()
        require(stride == 56 && count > 0 && offset in 64L..(bytes.size - count * stride).toLong()) {
            "Invalid ELF program header table"
        }
        val loader = "/system/bin/linker64\u0000".toByteArray()
        require((0 until count).any { i ->
            val header = offset.toInt() + i * stride
            if (elf.getInt(header) != 3) return@any false // PT_INTERP
            val path = elf.getLong(header + 8)
            elf.getLong(header + 32) == loader.size.toLong() &&
                path in 0L..(bytes.size - loader.size).toLong() &&
                loader.indices.all { bytes[path.toInt() + it] == loader[it] }
        }) { "Expected Android Bionic loader /system/bin/linker64" }

        outLib.parentFile.mkdirs()
        outLib.writeBytes(bytes)

        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }
        shaFile.parentFile.mkdirs()
        shaFile.writeText("$digest  ${outLib.name}\n")
        logger.lifecycle("Synced nxp arm64-v8a core (${bytes.size} bytes, sha256=$digest)")
    }
}

val coreBinPath = providers.gradleProperty("nexusCoreBin")
    .orElse(providers.environmentVariable("NEXUS_CORE_BIN"))
val syncNexusCore = tasks.register<SyncNexusCore>("syncNexusCore") {
    group = "build"
    description = "Validates the nxp AArch64 executable and generates the sidecar and SHA-256 asset."
    binary.set(layout.projectDirectory.file(coreBinPath))
    jniLibs.set(layout.buildDirectory.dir("generated/nxp/jniLibs"))
    assets.set(layout.buildDirectory.dir("generated/nxp/assets"))
}

androidComponents.onVariants { variant ->
    variant.sources.jniLibs?.addGeneratedSourceDirectory(syncNexusCore, SyncNexusCore::jniLibs)
    variant.sources.assets?.addGeneratedSourceDirectory(syncNexusCore, SyncNexusCore::assets)
}
