package main

import "runtime/debug"

// Version is set at build time via ldflags, which only release builds do.
var Version = "dev"

// currentVersion returns the version that is running. If none was set at build
// time, as with "go run ...@latest", it is the one that Go recorded in the binary.
func currentVersion() string {
	info, _ := debug.ReadBuildInfo()
	return versionFrom(Version, info)
}

// versionFrom returns the version set at build time or, if that is still "dev",
// the version of the main module. info is nil for a binary without build
// information, and a build outside of a module version has "(devel)" or nothing.
func versionFrom(set string, info *debug.BuildInfo) string {
	if set != "dev" || info == nil || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return set
	}
	return info.Main.Version
}
