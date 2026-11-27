package main

import (
	"context"
	"errors"
	"fmt"
	"unsafe"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

var (
	findWindowEx = windows.NewLazySystemDLL("user32.dll").NewProc("FindWindowExW")
	taskDialog   = windows.NewLazySystemDLL("comctl32.dll").NewProc("TaskDialogIndirect")
)

func desktopMessageDialog(ctx context.Context, options runtime.MessageDialogOptions) (string, error) {
	if len(options.Buttons) == 0 {
		return runtime.MessageDialog(ctx, options)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	owner, err := dialogOwner()
	if err != nil {
		return "", err
	}
	if err := taskDialog.Find(); err != nil {
		return "", fmt.Errorf("load Windows confirmation dialog: %w", err)
	}
	return runTaskConfirmation(uintptr(owner), options, func(config *taskDialogConfig) (int32, error) {
		var pressed int32
		result, _, _ := taskDialog.Call(uintptr(unsafe.Pointer(config)), uintptr(unsafe.Pointer(&pressed)), 0, 0)
		if result != 0 {
			return 0, fmt.Errorf("Windows confirmation dialog failed (HRESULT 0x%08X)", uint32(result))
		}
		return pressed, nil
	})
}

func dialogOwner() (windows.HWND, error) {
	class, err := windows.UTF16PtrFromString(workbenchWindowClass)
	if err != nil {
		return 0, err
	}
	process := windows.GetCurrentProcessId()
	var after uintptr
	for {
		window, _, _ := findWindowEx.Call(0, after, uintptr(unsafe.Pointer(class)), 0)
		if window == 0 {
			return 0, errors.New("Certificate Workbench window is unavailable for confirmation")
		}
		var pid uint32
		if _, err := windows.GetWindowThreadProcessId(windows.HWND(window), &pid); err == nil && pid == process {
			return windows.HWND(window), nil
		}
		after = window
	}
}
