plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.compose) apply false
}

// mcpp owns native dependencies and incremental compilation. Only the ARM64 build ships in the APK.
val workspaceScript = layout.projectDirectory.file("../scripts/build-android-workspace.sh")
val hostLibraryDir = layout.buildDirectory.dir("workspace-host")
val buildHostWorkspace = tasks.register<Exec>("buildHostWorkspace") {
    environment("JAVA_HOME", System.getProperty("java.home"))
    commandLine("bash", workspaceScript.asFile, "host", hostLibraryDir.get().asFile)
}

subprojects {
    tasks.withType<Test>().configureEach {
        dependsOn(buildHostWorkspace)
        jvmArgs("--enable-native-access=ALL-UNNAMED")
        inputs.dir(hostLibraryDir)
        systemProperty("java.library.path", hostLibraryDir.get().asFile.absolutePath)
    }
}
