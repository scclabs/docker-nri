package nri

import "errors"

// WatchProcessExit is a temporary placeholder until the pidfd watcher lands.
func WatchProcessExit(pid int, startTicks uint64, onExit func()) (func(), error) {
	return nil, errors.New("not implemented")
}
