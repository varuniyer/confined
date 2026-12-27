package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"syscall"
	"time"
)

// The variable names the descriptor to which the launch image writes the error that kept it from its command.
const reportVariable = "CONFINED_REPORT_DESCRIPTOR"

// takeReportDescriptor removes the variable and returns the descriptor, which an exec closes, or nil without it.
func takeReportDescriptor() *int {
	descriptor, err := strconv.Atoi(os.Getenv(reportVariable))
	os.Unsetenv(reportVariable)
	if err != nil {
		return nil
	}
	syscall.CloseOnExec(descriptor)
	return &descriptor
}

// launchFailure reads the report until the launch image executes its command or ends, and closes it. It gives
// up at the deadline, where the image has done neither, which verify then finds.
func launchFailure(report *os.File, deadline time.Time) error {
	defer report.Close()
	report.SetReadDeadline(deadline)
	if message, _ := io.ReadAll(report); len(message) > 0 {
		return fmt.Errorf("launch: %s", message)
	}
	return nil
}
