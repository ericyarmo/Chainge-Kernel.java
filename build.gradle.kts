plugins {
    java
    `maven-publish`
}

group = "io.chainge"
version = "0.1.0"

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

repositories {
    mavenCentral()
}

dependencies {
    // Ed25519 cryptography
    implementation("org.bouncycastle:bcprov-jdk18on:1.77")

    // JSON parsing for tests
    implementation("com.google.code.gson:gson:2.10.1")

    // Testing
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.1")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])

            pom {
                name.set("Chainge Kernel")
                description.set("Cryptographic receipts for the Chainge protocol")
                url.set("https://github.com/ericyarmo/Chainge-Kernel.java")

                licenses {
                    license {
                        name.set("MIT License")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
            }
        }
    }
}
