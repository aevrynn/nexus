import java.nio.ByteBuffer
import java.nio.ByteOrder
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
            // Checksums cover exactly the bytes extracted by PackageManager.
            keepDebugSymbols += setOf("**/libnxd.so", "**/libnxd-*.so")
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

/** Inspect the loader view. Stripped Android binaries need no section table. */
class AndroidElf(bytes: ByteArray) {
    private val elf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
    private val systemLibraries = setOf("libc.so", "libdl.so", "libm.so")

    private fun range(offset: Long, size: Long): Int {
        require(size >= 0 && offset >= 0 && offset <= elf.limit() - size) { "Invalid ELF range" }
        return offset.toInt()
    }

    fun validate(executable: Boolean) {
        require(elf.limit() >= 64 && elf.getInt(0) == 0x464c457f &&
            elf[4].toInt() == 2 && elf[5].toInt() == 1 && elf[6].toInt() == 1 &&
            elf.getShort(16).toInt() == 3 && elf.getShort(18).toInt() == 183 &&
            elf.getInt(20) == 1 && elf.getShort(52).toInt() == 64
        ) { "Expected little-endian Android ARM64 ELF64 ET_DYN" }
        val count = elf.getShort(56).toInt() and 0xffff
        val base = range(elf.getLong(32), count * 56L)
        require(base >= 64 && elf.getShort(54).toInt() == 56 && count > 0) { "Invalid program headers" }
        val loads = mutableListOf<Int>()
        var dynamic: IntRange? = null
        var interpreter = false
        val entry = elf.getLong(24)
        var executableSegment = false
        for (i in 0 until count) {
            val ph = base + 56 * i
            val size = elf.getLong(ph + 32)
            val offset = range(elf.getLong(ph + 8), size)
            when (elf.getInt(ph)) {
                1 -> { // PT_LOAD
                    val align = elf.getLong(ph + 48)
                    val address = elf.getLong(ph + 16)
                    require(address >= 0 && size <= elf.getLong(ph + 40) &&
                        align >= 16384 && (align and (align - 1)) == 0L &&
                        address % align == offset % align
                    ) { "Invalid or unaligned PT_LOAD (16 KiB minimum)" }
                    if ((elf.getInt(ph + 4) and 1) != 0 && size > 0 &&
                        (!executable || (entry >= address && entry - address < size))) executableSegment = true
                    loads.add(ph)
                }
                2 -> { // PT_DYNAMIC
                    require(dynamic == null && size > 0 && size % 16 == 0L) { "Invalid dynamic section" }
                    dynamic = offset until offset + size.toInt()
                }
                3 -> { // PT_INTERP
                    val loader = "/system/bin/linker64\u0000".toByteArray()
                    require(executable && !interpreter && size == loader.size.toLong() &&
                        loader.indices.all { elf[offset + it] == loader[it] }
                    ) { "Unexpected program interpreter" }
                    interpreter = true
                }
            }
        }
        require(executableSegment && interpreter == executable && (entry != 0L) == executable) {
            "Expected " + if (executable) "an Android PIE with /system/bin/linker64" else "a shared module"
        }
        checkDependencies(requireNotNull(dynamic) { "Missing PT_DYNAMIC" }, loads, executable)
    }

    private fun checkDependencies(dynamic: IntRange, loads: List<Int>, executable: Boolean) {
        var strings = -1L
        var length = -1L
        var terminated = false
        val needed = mutableListOf<Long>()
        for (pos in dynamic step 16) {
            val value = elf.getLong(pos + 8)
            when (elf.getLong(pos)) {
                0L -> { terminated = true; break }
                1L -> needed.add(value) // DT_NEEDED
                5L -> { require(strings < 0 && value >= 0); strings = value }
                10L -> { require(length < 0 && value > 0); length = value }
                15L, 29L -> error("Runtime library search paths are not allowed")
            }
        }
        require(terminated && strings >= 0 && length > 0) { "Invalid dynamic string table" }
        // DT_STRTAB is a virtual address. Translate it through a file-backed LOAD.
        val load = loads.firstOrNull { ph ->
            val delta = strings - elf.getLong(ph + 16)
            delta >= 0 && delta <= elf.getLong(ph + 32) - length
        } ?: error("Unmapped dynamic string table")
        val base = range(elf.getLong(load + 8) + (strings - elf.getLong(load + 16)), length)
        var hasLibc = false
        for (index in needed) {
            require(index in 0L until length) { "Invalid DT_NEEDED offset" }
            val name = systemLibraries.firstOrNull { lib ->
                lib.length < length - index && elf[base + index.toInt() + lib.length].toInt() == 0 &&
                    lib.indices.all { elf[base + index.toInt() + it].toInt() == lib[it].code }
            } ?: error("External DT_NEEDED dependency at string offset $index")
            if (name == "libc.so") hasLibc = true
        }
        require(!executable || hasLibc) { "Missing Bionic libc.so dependency" }
    }
}

abstract class SyncNexusCore : DefaultTask() {
    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val binary: RegularFileProperty

    @get:Input
    abstract val moduleNames: ListProperty<String>

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val modules: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val jniLibs: DirectoryProperty

    @get:OutputDirectory
    abstract val assets: DirectoryProperty

    @TaskAction
    fun sync() {
        val libRoot = jniLibs.get().asFile
        val assetRoot = assets.get().asFile
        // Also remove stale generated files after a module is retired or a
        // developer switches back to a UI-only debug build.
        check(libRoot.deleteRecursively() && assetRoot.deleteRecursively()) { "Cannot clean generated nxd files" }
        check(libRoot.mkdirs() && assetRoot.mkdirs()) { "Cannot create generated nxd directories" }
        val core = binary.orNull?.asFile ?: return
        val libs = libRoot.resolve("arm64-v8a")
        check(libs.mkdir()) { "Cannot create $libs" }
        val checksums = StringBuilder()
        fun install(src: File, name: String, executable: Boolean) {
            require(src.isFile) { "Missing Android artifact: $src" }
            val bytes = src.readBytes()
            try {
                AndroidElf(bytes).validate(executable)
            } catch (error: RuntimeException) {
                throw GradleException("Invalid Android artifact $src: ${error.message}", error)
            }
            libs.resolve(name).writeBytes(bytes)
            val sha = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
            checksums.append(sha).append("  ").append(name).append('\n')
        }
        install(core, "libnxd.so", true)
        val inputsByName = modules.files.associateBy { it.name }
        for (name in moduleNames.get()) install(inputsByName.getValue(name), name, false)
        assetRoot.resolve("nxd.sha256").writeText(checksums.toString())
        logger.lifecycle("Synced nxd and ${inputsByName.size} bundled ARM64 protocol modules")
    }
}

val coreBinPath = providers.gradleProperty("nexusCoreBin")
    .orElse(providers.environmentVariable("NEXUS_CORE_BIN"))
val coreFile = layout.projectDirectory.file(coreBinPath)
val protocolList = rootProject.layout.projectDirectory.file("../packaging/protocol-modules.list")
val androidModuleNames = providers.fileContents(protocolList).asText.map { text ->
    val seen = mutableSetOf<String>()
    val moduleName = Regex("[a-z0-9]+")
    val names = text.lineSequence().filter { it.isNotBlank() }.mapNotNull { line ->
        val fields = line.trim().split(Regex("\\s+"))
        val name = fields.first()
        require(fields.size > 1 && name.matches(moduleName) && seen.add(name)) {
            "Invalid or duplicate protocol module declaration: $line"
        }
        if ("android" in fields.drop(1)) "libnxd-$name.so" else null
    }.toList()
    require(names.isNotEmpty()) { "No Android protocol modules in protocol-modules.list" }
    names.sorted()
}
val syncNexusCore = tasks.register<SyncNexusCore>("syncNexusCore") {
    group = "build"
    description = "Validate and package the nxd executable, protocol modules and SHA-256 manifest."
    binary.set(coreFile)
    moduleNames.set(androidModuleNames)
    modules.from(coreFile.zip(androidModuleNames) { exe, names ->
        names.map { exe.asFile.resolveSibling(it) }
    }.orElse(emptyList()))
    jniLibs.set(layout.buildDirectory.dir("generated/nxd/jniLibs"))
    assets.set(layout.buildDirectory.dir("generated/nxd/assets"))
}

// Keep UI-only debug, lint and JVM tests available. Enforce the native
// payload only on tasks that emit a release APK or App Bundle.
if (!coreBinPath.isPresent) {
    tasks.matching { it.name == "packageRelease" || it.name == "packageReleaseBundle" }.configureEach {
        doFirst { throw GradleException("Release packaging requires NEXUS_CORE_BIN or -PnexusCoreBin") }
    }
}

androidComponents.onVariants { variant ->
    variant.sources.jniLibs?.addGeneratedSourceDirectory(syncNexusCore, SyncNexusCore::jniLibs)
    variant.sources.assets?.addGeneratedSourceDirectory(syncNexusCore, SyncNexusCore::assets)
}
