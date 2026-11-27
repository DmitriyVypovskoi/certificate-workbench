package diagnostics

import (
	"errors"
	"golang.org/x/sys/windows"
)

func verifyPermissions(path string) error {
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	control, _, e := sd.Control()
	if e != nil {
		return e
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("private file DACL is not protected")
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	if acl == nil {
		return errors.New("private file has a null DACL")
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	expected, e := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;FA;;;SY)")
	if e != nil {
		return e
	}
	// Compare the canonical DACL component, excluding owner/group serialization.
	a, _, e := expected.DACL()
	if e != nil {
		return e
	}
	one, e := windows.NewSecurityDescriptor()
	if e != nil {
		return e
	}
	if e = one.SetDACL(acl, true, false); e != nil {
		return e
	}
	two, e := windows.NewSecurityDescriptor()
	if e != nil {
		return e
	}
	if e = two.SetDACL(a, true, false); e != nil {
		return e
	}
	if one.String() != two.String() {
		return errors.New("private file DACL differs from current-user and SYSTEM-only access")
	}
	return nil
}
