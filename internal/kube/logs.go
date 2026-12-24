package kube

import "regexp"

// reNoLog is what the kubelet answers in place of a container's log when the log is gone. kubectl prints it as if it
// were the log and exits 0. The first is said once the container is removed, the others when its file is.
var reNoLog = regexp.MustCompile(`^\s*(?:unable to retrieve container logs for |failed to (?:try resolving symlinks in path|open log file) "/var/log/pods/)`)

// NoLog reports whether text read as a container's log is the kubelet saying that it has none.
func NoLog(text string) bool { return reNoLog.MatchString(text) }
