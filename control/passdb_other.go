//go:build !linux

package main

import "fmt"

func importPassdb(_ []byte) error { return fmt.Errorf("Samba credential application requires Linux") }
