package main

import (
	"testing"

	"confined/generator/systemcallnames"
	"confined/generator/systemcallnumbers"
)

// The table holds every SYS_ name of both packages under the number that the package gives it.
func TestTableHoldsEveryNameOfBothPackages(t *testing.T) {
	for _, architecture := range []string{"arm64", "amd64"} {
		packageNumbers, err := systemcallnames.Numbers(architecture)
		if err != nil {
			t.Fatal(err)
		}
		for packagePath, packageNames := range packageNumbers {
			// Each package names more than 200 system calls on both architectures.
			if len(packageNames) < 200 {
				t.Errorf("%s: %s gave %d names", architecture, packagePath, len(packageNames))
			}
			for name, systemCallNumber := range packageNames {
				if tableNumber, inTable := systemcallnumbers.SystemCallNumbersByName[architecture][name]; !inTable || tableNumber != systemCallNumber {
					t.Errorf("%s: %s gives %s the number %d, and the table holds %d (%t)", architecture, packagePath, name, systemCallNumber, tableNumber, inTable)
				}
			}
		}
	}
	// The kernel's arm64 table holds sync_file_range at 84, and syscall names it sync_file_range2 as well.
	for _, name := range []string{"sync_file_range", "sync_file_range2"} {
		if systemcallnumbers.SystemCallNumbersByName["arm64"][name] != 84 {
			t.Errorf("arm64: the table holds %d for %s", systemcallnumbers.SystemCallNumbersByName["arm64"][name], name)
		}
	}
}
