package main

import (
	"testing"
	"unsafe"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

func TestTaskDialogPackedLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout checked against the Windows x64 headers")
	}
	var config taskDialogConfig
	var button taskDialogButton
	if unsafe.Sizeof(config) != 160 ||
		unsafe.Offsetof(config.parent) != 4 ||
		unsafe.Offsetof(config.buttons) != 64 ||
		unsafe.Offsetof(config.defaultButton) != 72 ||
		unsafe.Offsetof(config.width) != 156 ||
		unsafe.Sizeof(button) != 12 ||
		unsafe.Offsetof(button.text) != 4 {
		t.Fatal("unexpected layout for Windows TASKDIALOGCONFIG or TASKDIALOG_BUTTON")
	}
}

func TestWindowsTaskConfirmation(t *testing.T) {
	for _, labels := range [][2]string{
		{"Overwrite", "Rename"},
		{"Send requests", "Cancel"},
		{"Connect", "Cancel"},
		{"Disable for this session", "Keep asking"},
		{"Clear cache", "Cancel"},
		{"Close", "Keep open"},
	} {
		t.Run(labels[0], func(t *testing.T) {
			options := runtime.MessageDialogOptions{
				Title: "Review", Message: "Confirm this action", Type: runtime.WarningDialog,
				Buttons: labels[:], DefaultButton: labels[1], CancelButton: labels[1],
			}
			for _, response := range []struct {
				id   int32
				want string
			}{
				{100, labels[0]},
				{101, labels[1]},
				{2, labels[1]}, // Escape, Alt-F4 or the window's close button.
				{6, ""},        // A generic Yes cannot approve a custom action.
			} {
				got, err := runTaskConfirmation(0, options, func(config *taskDialogConfig) (int32, error) {
					if config.buttonCount != 2 || config.defaultButton != 101 || config.flags&8 == 0 {
						t.Fatal("dialog must offer both choices and default to the safe action")
					}
					return response.id, nil
				})
				if got != response.want || (err != nil) != (response.want == "") {
					t.Fatalf("button %d: got %q, %v; want %q", response.id, got, err, response.want)
				}
			}
		})
	}
}
