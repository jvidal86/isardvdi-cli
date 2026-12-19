package commands

import "golang.org/x/sys/windows"

// currentUserSID is this user's SID (S-1-5-21-...; "" if unknown). A scheduled task's UserId is
// best given as a SID: names like AzureAD\Name (school Microsoft 365 accounts) can fail to map.
func currentUserSID() string {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return ""
	}
	return u.User.Sid.String()
}
