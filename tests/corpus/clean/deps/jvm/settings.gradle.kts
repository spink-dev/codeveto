pluginManagement {
    repositories {
        gradlePluginPortal()
        google()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        exclusiveContent {
            forRepository {
                maven { url = uri("https://maven.pkg.jetbrains.space/public/p/compose/dev") }
            }
            filter { includeGroup("org.jetbrains.compose.compiler") }
        }
    }
}

rootProject.name = "shop"
include(":shop-model", ":shop-service")
