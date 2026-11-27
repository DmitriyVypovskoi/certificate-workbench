package workspace

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsPrivateWorkspaceACL(t *testing.T) {
	t.Run("default workspace owner", func(t *testing.T) {
		checkPrivateWorkspaceACL(t, nil)
	})
	t.Run("local Administrators owner", func(t *testing.T) {
		admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			t.Fatal(err)
		}
		enabled, err := windows.Token(0).IsMember(admins)
		if err != nil {
			t.Fatal(err)
		}
		if !enabled {
			t.Skip("test setup requires an enabled local Administrators group")
		}
		checkPrivateWorkspaceACL(t, admins)
	})
}

func checkPrivateWorkspaceACL(t *testing.T, setupOwner *windows.SID) {
	t.Helper()
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if setupOwner != nil {
		for _, area := range []string{"generated/keys", ".workbench/transactions"} {
			err := windows.SetNamedSecurityInfo(filepath.Join(store.Path, area), windows.SE_FILE_OBJECT,
				windows.OWNER_SECURITY_INFORMATION, setupOwner, nil, nil, nil)
			if err != nil {
				t.Fatalf("set temporary test directory owner: %v", err)
			}
		}
	}
	keys, err := store.Area("generated/keys")
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Close()
	plan, err := keys.Prepare("test.key", []byte("synthetic private material"))
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Destroy()
	if err = keys.Commit(plan); err != nil {
		t.Fatal(err)
	}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []struct{ path, inherit string }{
		{"generated/keys", "OICI"},
		{".workbench/transactions", "OICI"},
		{"generated/keys/test.key", ""},
	} {
		t.Run(target.path, func(t *testing.T) {
			sd, err := windows.GetNamedSecurityInfo(filepath.Join(store.Path, target.path), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatal(err)
			}
			control, _, err := sd.Control()
			if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
				t.Fatalf("DACL must be protected: %v", err)
			}
			actual, _, err := sd.DACL()
			if err != nil || actual == nil {
				t.Fatalf("missing DACL: %v", err)
			}
			want, err := windows.SecurityDescriptorFromString("D:(A;" + target.inherit + ";FA;;;" + user.User.Sid.String() + ")(A;" + target.inherit + ";FA;;;SY)")
			if err != nil {
				t.Fatal(err)
			}
			got, err := windows.NewSecurityDescriptor()
			if err != nil {
				t.Fatal(err)
			}
			if err = got.SetDACL(actual, true, false); err != nil {
				t.Fatal(err)
			}
			if got.String() != want.String() {
				t.Fatal("DACL grants access other than full access for the current user and LocalSystem")
			}
		})
	}
}
