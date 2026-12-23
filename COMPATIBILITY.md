# Compatibility

The module follows semantic versioning from v1.0.0. The exported API of
package `errortracking` and the redaction it applies are the compatibility
contract: a release never sends data an earlier v1 release removed. It
supports the Go version in `.go-version` and the newest released Go version.
