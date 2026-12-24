// Compiles and tests the files. An app copies them, or includes this directory as a module.
plugins {
    kotlin("jvm") version "2.5.0"
}

repositories {
    mavenCentral()
}

dependencies {
    compileOnly("com.squareup.okhttp3:okhttp:5.5.1") // for OlusoInterceptor.kt only
    testImplementation("com.squareup.okhttp3:okhttp:5.5.1")
    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
    testLogging { events("passed", "skipped", "failed") }
}
