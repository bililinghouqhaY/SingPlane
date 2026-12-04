// Package version reports build information for singplane-server.
package version

import "strings"

// These values can be set at build time with the linker's -X flag.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Label returns the version as displayed in the startup log and CLI.
func Label() string {
	if Version == "dev" || strings.HasPrefix(Version, "v") {
		return Version
	}
	return "v" + Version
}

// String returns the server name and version, with any available build details.
func String() string {
	name := "singplane-server " + Label()
	var details []string
	if Commit != "none" && Commit != "" {
		details = append(details, "commit "+Commit)
	}
	if Date != "unknown" && Date != "" {
		details = append(details, "built "+Date)
	}
	if len(details) == 0 {
		return name
	}
	return name + " (" + strings.Join(details, ", ") + ")"
}
