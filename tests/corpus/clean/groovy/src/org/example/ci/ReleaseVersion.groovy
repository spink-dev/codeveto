package org.example.ci

import groovy.transform.CompileStatic
import groovy.transform.EqualsAndHashCode

/**
 * A release version: semantic version plus build metadata.
 *
 * Parsed from tags such as "v2.14.3" or "2.14.3-rc.1"; ordered by
 * precedence as semver defines it (build metadata is ignored when
 * comparing).
 */
@CompileStatic
@EqualsAndHashCode(excludes = ['build'])
final class ReleaseVersion implements Comparable<ReleaseVersion>, Serializable {

    private static final long serialVersionUID = 1L

    private static final String PATTERN =
        /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/

    final int major
    final int minor
    final int patch
    final String preRelease
    final String build

    ReleaseVersion(int major, int minor, int patch, String preRelease = null, String build = null) {
        if (major < 0 || minor < 0 || patch < 0) {
            throw new IllegalArgumentException("negative version component: $major.$minor.$patch")
        }
        this.major = major
        this.minor = minor
        this.patch = patch
        this.preRelease = preRelease ?: null
        this.build = build ?: null
    }

    static ReleaseVersion parse(String text) {
        def matcher = (text?.trim() ?: '') =~ PATTERN
        if (!matcher.matches()) {
            throw new IllegalArgumentException("not a release version: '${text}'")
        }
        return new ReleaseVersion(
            matcher.group(1) as int,
            matcher.group(2) as int,
            matcher.group(3) as int,
            matcher.group(4),
            matcher.group(5),
        )
    }

    /** A snapshot version for a CI build: 0.0.0-ci.<number>+<short sha>. */
    static ReleaseVersion fromBuild(int buildNumber, String commit) {
        String sha = commit.length() > 12 ? commit.substring(0, 12) : commit
        return new ReleaseVersion(0, 0, 0, "ci.${buildNumber}".toString(), sha ?: null)
    }

    ReleaseVersion bumpMajor() { new ReleaseVersion(major + 1, 0, 0) }

    ReleaseVersion bumpMinor() { new ReleaseVersion(major, minor + 1, 0) }

    ReleaseVersion bumpPatch() {
        preRelease ? new ReleaseVersion(major, minor, patch) : new ReleaseVersion(major, minor, patch + 1)
    }

    boolean isStable() { preRelease == null && major > 0 }

    @Override
    int compareTo(ReleaseVersion other) {
        int byCore = major <=> other.major ?: minor <=> other.minor ?: patch <=> other.patch
        if (byCore != 0) {
            return byCore
        }
        if (preRelease == other.preRelease) {
            return 0
        }
        if (preRelease == null) {
            return 1
        }
        if (other.preRelease == null) {
            return -1
        }
        return comparePreRelease(preRelease.split(/\./), other.preRelease.split(/\./))
    }

    private static int comparePreRelease(String[] left, String[] right) {
        int shared = Math.min(left.length, right.length)
        for (int i = 0; i < shared; i++) {
            String a = left[i]
            String b = right[i]
            boolean numericA = a.isNumber()
            boolean numericB = b.isNumber()
            int result
            if (numericA && numericB) {
                result = (a as BigInteger) <=> (b as BigInteger)
            } else if (numericA) {
                result = -1
            } else if (numericB) {
                result = 1
            } else {
                result = a <=> b
            }
            if (result != 0) {
                return result
            }
        }
        return left.length <=> right.length
    }

    String tag() { "v${this}" }

    @Override
    String toString() {
        StringBuilder out = new StringBuilder("$major.$minor.$patch")
        if (preRelease) {
            out << '-' << preRelease
        }
        if (build) {
            out << '+' << build
        }
        return out.toString()
    }
}
