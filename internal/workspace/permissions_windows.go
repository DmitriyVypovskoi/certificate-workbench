package workspace

import (
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
)

var reopenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

// Set a protected DACL on the already opened object, never a path re-resolution.
// Only the current user and LocalSystem receive access; administrators can still
// use OS ownership privileges. Failure prevents writing key material.
func restrict(f *os.File, dir bool) error {
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	flags := uintptr(0)
	inherit := ""
	if dir {
		flags = windows.FILE_FLAG_BACKUP_SEMANTICS
		inherit = "OICI"
	}
	h, _, callErr := reopenFile.Call(f.Fd(), windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, flags)
	if windows.Handle(h) == windows.InvalidHandle {
		return fmt.Errorf("cannot secure workspace object: %w", callErr)
	}
	defer windows.CloseHandle(windows.Handle(h))
	existing, e := windows.GetSecurityInfo(windows.Handle(h), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	owner, _, e := existing.Owner()
	if e != nil {
		return e
	}
	if !owner.Equals(user.User.Sid) {
		return errors.New("private workspace area must be owned by the current user")
	}
	sd, e := windows.SecurityDescriptorFromString("D:P(A;" + inherit + ";FA;;;" + user.User.Sid.String() + ")(A;" + inherit + ";FA;;;SY)")
	if e != nil {
		return e
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	return windows.SetSecurityInfo(windows.Handle(h), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
