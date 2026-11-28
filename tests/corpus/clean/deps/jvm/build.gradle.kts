plugins {
    id("org.springframework.boot") version "3.4.1"
    id("io.spring.dependency-management") version "1.1.7"
    kotlin("jvm") version "2.1.0"
    kotlin("plugin.spring") version "2.1.0"
    `maven-publish`
}

group = "com.example.shop"
version = "1.8.0"

val ktorVersion: String by project

repositories {
    google()
    mavenCentral()
    // A mirror would go here: maven("https://repo.example-mirror.net/m2")
}

dependencies {
    implementation(platform("org.jetbrains.kotlinx:kotlinx-coroutines-bom:1.10.1"))
    implementation("org.springframework.boot:spring-boot-starter-webflux")
    implementation("io.ktor:ktor-client-core:$ktorVersion")
    implementation("com.fasterxml.jackson.module:jackson-module-kotlin:2.18.2")
    implementation(project(":shop-model"))
    implementation(libs.micrometer.prometheus)
    testImplementation("org.springframework.boot:spring-boot-starter-test") {
        exclude(group = "org.mockito", module = "mockito-core")
    }
    testImplementation("io.mockk:mockk:1.13.14")
}

publishing {
    repositories {
        maven {
            name = "internal"
            url = uri("https://nexus.example.com/repository/releases")
            credentials(PasswordCredentials::class)
        }
    }
}

tasks.withType<Test> {
    useJUnitPlatform()
}
