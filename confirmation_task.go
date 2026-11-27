package main

import (
	"errors"
	"runtime"
	"slices"
	"strings"
	"unicode/utf16"
	"unsafe"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

const (
	taskDialogFirstButton = 100
	taskDialogCancel      = 2 // IDCANCEL
)

// The Windows SDK declares both task dialog structs with one-byte packing.
// Copy pointer values to byte arrays to preserve the unaligned native offsets.
type taskDialogPointer [unsafe.Sizeof(uintptr(0))]byte

func taskPointer(value uintptr) taskDialogPointer {
	return *(*taskDialogPointer)(unsafe.Pointer(&value))
}

type taskDialogButton struct {
	id   int32
	text taskDialogPointer
}

type taskDialogConfig struct {
	size             uint32
	parent           taskDialogPointer
	instance         taskDialogPointer
	flags            uint32
	commonButtons    uint32
	title            taskDialogPointer
	mainIcon         taskDialogPointer
	mainInstruction  taskDialogPointer
	content          taskDialogPointer
	buttonCount      uint32
	buttons          taskDialogPointer
	defaultButton    int32
	radioCount       uint32
	radioButtons     taskDialogPointer
	defaultRadio     int32
	verificationText taskDialogPointer
	expandedInfo     taskDialogPointer
	expandedLabel    taskDialogPointer
	collapsedLabel   taskDialogPointer
	footerIcon       taskDialogPointer
	footer           taskDialogPointer
	callback         taskDialogPointer
	callbackData     taskDialogPointer
	width            uint32
}

func runTaskConfirmation(parent uintptr, options wailsruntime.MessageDialogOptions, show func(*taskDialogConfig) (int32, error)) (string, error) {
	const allowCancellation = 0x8
	const positionRelativeToWindow = 0x1000

	defaultIndex := slices.Index(options.Buttons, options.DefaultButton)
	cancelIndex := slices.Index(options.Buttons, options.CancelButton)
	if defaultIndex < 0 || cancelIndex < 0 {
		return "", errors.New("the confirmation needs explicit default and cancel choices")
	}

	var pinned runtime.Pinner
	defer pinned.Unpin()
	wide := func(value string) (taskDialogPointer, error) {
		if strings.ContainsRune(value, 0) {
			return taskDialogPointer{}, errors.New("dialog text contains a NUL character")
		}
		text := append(utf16.Encode([]rune(value)), 0)
		pinned.Pin(&text[0])
		return taskPointer(uintptr(unsafe.Pointer(&text[0]))), nil
	}
	title, err := wide(options.Title)
	if err != nil {
		return "", err
	}
	content, err := wide(options.Message)
	if err != nil {
		return "", err
	}
	buttons := make([]taskDialogButton, len(options.Buttons))
	for i, label := range options.Buttons {
		text, err := wide(label)
		if err != nil {
			return "", err
		}
		buttons[i] = taskDialogButton{id: int32(taskDialogFirstButton + i), text: text}
	}
	pinned.Pin(&buttons[0])
	config := taskDialogConfig{
		size:          uint32(unsafe.Sizeof(taskDialogConfig{})),
		parent:        taskPointer(parent),
		flags:         allowCancellation | positionRelativeToWindow,
		title:         title,
		content:       content,
		buttonCount:   uint32(len(buttons)),
		buttons:       taskPointer(uintptr(unsafe.Pointer(&buttons[0]))),
		defaultButton: int32(taskDialogFirstButton + defaultIndex),
	}
	if options.Type == wailsruntime.WarningDialog {
		config.mainIcon = taskPointer(0xffff) // TD_WARNING_ICON (MAKEINTRESOURCEW(-1))
	}
	pressed, err := show(&config)
	if err != nil {
		return "", err
	}
	if pressed == taskDialogCancel {
		return options.CancelButton, nil
	}
	index := int(pressed) - taskDialogFirstButton
	if index < 0 || index >= len(options.Buttons) {
		return "", errors.New("Windows returned an unknown confirmation button")
	}
	return options.Buttons[index], nil
}
