//go:build !windows

package commands

func currentUserSID() string { return "" }
