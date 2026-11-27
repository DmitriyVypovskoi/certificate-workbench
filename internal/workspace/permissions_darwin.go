//go:build darwin && cgo

package workspace

/*
#include <sys/acl.h>
#include <errno.h>
static int workbench_clear_acl(int fd) {
 acl_t acl=acl_init(0); if(!acl)return errno;
 int result=acl_set_fd_np(fd,acl,ACL_TYPE_EXTENDED);int err=result==0?0:errno;
 acl_free(acl);return err;
}
*/
import "C"
import (
	"os"
	"syscall"
)

func restrict(f *os.File, dir bool) error {
	mode := os.FileMode(0600)
	if dir {
		mode = 0700
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if code := C.workbench_clear_acl(C.int(f.Fd())); code != 0 {
		return syscall.Errno(code)
	}
	return nil
}
