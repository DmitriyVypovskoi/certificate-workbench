//go:build darwin && (desktop || production)

package main

// Wails 2.15's file dialog uses UTType; explicitly link its system framework.

// #cgo LDFLAGS: -framework UniformTypeIdentifiers
import "C"
