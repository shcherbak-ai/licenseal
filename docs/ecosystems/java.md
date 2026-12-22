---
title: "Java and the JVM"
description: "Java and the JVM: the files licenseal reads, what counts as a dev dependency, what is off-registry, and what is not evaluated."
---

# Java and the JVM

What licenseal reads in a Maven or Gradle build. The rules that hold for every ecosystem are under [How a scan works](../concepts/index.md).

- **Registry:** Maven Central and [deps.dev](../security/license-sources.md); `dl.google.com` and `repo.jenkins-ci.org` as fallbacks
- **Manifests:** Maven `pom.xml`; Gradle `build.gradle`, `build.gradle.kts` (read, never run)
- **Lockfiles:** `gradle.lockfile`

## What is read

- A `pom.xml` as Maven builds it, with and without `--no-transitive`: with the properties, the `<dependencyManagement>`, and the `<dependencies>` of its parents, published ones included, the BOMs they import, and the dependencies of every profile in `<profiles>`. A property that the project sets replaces its parent's in all it inherits. A version that the project or a parent manages comes before a BOM's.
- A parent or a BOM that is neither in the scan nor on a registry is an [analysis gap](../concepts/check-failures.md#analysis-gaps), and so is a dependency whose `groupId` or `artifactId` is missing or holds an unknown property.
- In a Gradle build file, which is read and never run: the declarations of a `dependencies { … }` block whose coordinates are written out, in string, map, or list form, or through a name that the same file sets once to a string.
- A declaration that only the running build can resolve (a version catalog accessor, a variable set elsewhere) is an [analysis gap](../concepts/check-failures.md#analysis-gaps), unless the project's `gradle.lockfile` lists what it resolved to.
- A Gradle coordinate declared without a version (a BOM or a plugin supplies it) is reported at the artifact's latest release, as an [estimate](../concepts/version-resolution.md#estimates), when no `gradle.lockfile` [covers](../concepts/dependency-resolution.md) it.
- The version a `pom.xml` declares, or inherits, takes precedence over the versions its other dependencies require, in that module only: a version another module gets is a row of its own, and so is one that a `gradle.lockfile` holds.
- An artifact that another module of the scanned build defines is not reported, unless a `gradle.lockfile` lists it. A dependency, a parent, or a BOM at another version than the one in the tree is the published one.

## Dev dependencies

Maven scopes `test`, `provided`, and `system` are dev; `compile` and `runtime` are production. The scope can come from a property or from the `<dependencyManagement>` entry of the POM, a parent, or an imported BOM; one that a profile manages or imports is not read, and the dependency counts as production.

Gradle goes by configuration name, and a declaration under a name in neither list is skipped:

- production: `implementation`, `api`, `compile`, `runtime`, `runtimeOnly`, `compileOnly`, `compileOnlyApi`, `compileClasspath`, `runtimeClasspath`, `providedCompile`, `providedRuntime`, `annotationProcessor`, `kapt`, `ksp`, `kaptTest`, `releaseImplementation`, `releaseApi`, `releaseRuntimeOnly`, `shadow`;
- dev: `testImplementation`, `testApi`, `testCompileOnly`, `testRuntimeOnly`, `testCompileClasspath`, `testRuntimeClasspath`, `androidTestImplementation`, `androidTestApi`, `androidTestCompileOnly`, `androidTestRuntimeOnly`, `testFixturesApi`, `testFixturesImplementation`, `debugImplementation`, `debugApi`, `debugRuntimeOnly`, `developmentOnly`, `checkstyle`, `spotbugs`, `pmd`, `detekt`, `jacocoAgent`, `jacocoAnt`.

In a `gradle.lockfile`, an entry is dev when every classpath it is listed for belongs to tests, test fixtures, the debug variant, `developmentOnly`, or one of the tools above. The debug variant counts as production when the file locks no other one.

## Off-registry dependencies

A Maven `system`-scoped dependency, which is a local JAR, is reported as an [off-registry dependency](../concepts/off-registry.md).

## Not evaluated

- Profile activation conditions.
- A parent chain or BOM nesting deeper than 5 levels.
- In a Gradle build file: version catalogs, `platform(...)` references, and dynamic blocks.

## See also

- [Dependency resolution](../concepts/dependency-resolution.md) and [Versions and estimates](../concepts/version-resolution.md), which apply to every ecosystem
- [Network egress](../security/network.md), for the hosts contacted and what each is asked
