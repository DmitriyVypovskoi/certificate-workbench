package workspace

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The FILE_ID_INFO structure uses a 128-bit identifier even on volumes where
// the identifier is shorter. A name alone cannot identify a re-opened object.
type windowsFileID struct {
	volume uint64
	file   [16]byte
}

func fileID(handle windows.Handle) (windowsFileID, error) {
	var id windowsFileID
	err := windows.GetFileInformationByHandleEx(handle, windows.FileIdInfo, (*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id)))
	return id, err
}

// Go's os.Root opens objects with NtCreateFile. Use the documented Win32 path
// API to request WRITE_DAC on a second handle. Check the volume and file ID
// while both are open, so a path swap cannot redirect the permission change.
func openForDACL(f *os.File, dir bool) (windows.Handle, error) {
	defer runtime.KeepAlive(f)
	original := windows.Handle(f.Fd())
	id, err := fileID(original)
	if err != nil {
		return 0, fmt.Errorf("read workspace object identity: %w", err)
	}
	const volumeNameGUID = 1
	name := make([]uint16, 32768)
	size, err := windows.GetFinalPathNameByHandle(original, &name[0], uint32(len(name)), volumeNameGUID)
	if err != nil {
		return 0, fmt.Errorf("resolve workspace object on its volume: %w", err)
	}
	if size == 0 || size >= uint32(len(name)) {
		return 0, errors.New("cannot resolve a bounded workspace path")
	}

	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if dir {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := windows.CreateFile(&name[0], windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return 0, fmt.Errorf("open workspace object to set secure permissions: %w", err)
	}
	info := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir {
		windows.CloseHandle(h)
		return 0, errors.New("workspace object changed type")
	}
	openedID, err := fileID(h)
	if err != nil {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("verify reopened workspace object identity: %w", err)
	}
	if openedID != id {
		windows.CloseHandle(h)
		return 0, ErrChanged
	}
	return h, nil
}

// Only the current user and LocalSystem receive access. Failure prevents
// writing key material.
func restrict(f *os.File, dir bool) error {
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	h, e := openForDACL(f, dir)
	if e != nil {
		return e
	}
	defer windows.CloseHandle(h)
	existing, e := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	owner, _, e := existing.Owner()
	if e != nil {
		return e
	}
	if owner == nil {
		return errors.New("private workspace object has no owner")
	}
	if !owner.Equals(user.User.Sid) {
		// Windows can record its built-in Administrators group as the owner of
		// objects created by an administrator. Require that group to be enabled
		// for this process. This exception does not add the group to the DACL.
		if !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return errors.New("private workspace object is owned by a different account")
		}
		enabled, e := windows.Token(0).IsMember(owner)
		if e != nil {
			return fmt.Errorf("check Administrator membership for workspace owner: %w", e)
		}
		if !enabled {
			return errors.New("private workspace object is owned by local Administrators, but this process has no enabled Administrators membership")
		}
	}
	inherit := ""
	if dir {
		inherit = "OICI"
	}
	sd, e := windows.SecurityDescriptorFromString("D:P(A;" + inherit + ";FA;;;" + user.User.Sid.String() + ")(A;" + inherit + ";FA;;;SY)")
	if e != nil {
		return e
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
