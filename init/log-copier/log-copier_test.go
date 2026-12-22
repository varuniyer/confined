package logcopier

import (
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func logged(output, name string, limitsLines bool) string {
	var lines strings.Builder
	Lines(strings.NewReader(output), name, limitsLines, func(name, line string) { lines.WriteString(name + ": " + line + "\n") })
	return lines.String()
}

func TestLinesCutsALongLineAndGoesOn(t *testing.T) {
	expected := "long: " + strings.Repeat("a", lineBytes) + "\nlong: " + strings.Repeat("a", lineBytes) + "\nlong: aaaa\nlong: next\nlong: last without an end\n"
	if lines := logged(strings.Repeat("a", 2*lineBytes+4)+"\nnext\r\nlast without an end", "long", true); lines != expected {
		t.Errorf("a line of %d bytes and two lines gave %q", 2*lineBytes+4, lines)
	}
}

func TestLinesReplacesControlCharacters(t *testing.T) {
	expected := "forging: a?confined: failed: b\tc?[2Jd?e?f?g\u00a0h\n"
	if lines := logged("a\rconfined: failed: b\tc\x1b[2Jd\x7fe\u009bf\xffg\u00a0h\n", "forging", true); lines != expected {
		t.Errorf("the line gave %q in place of %q", lines, expected)
	}
}

func TestLinesDropsTheLinesBeyondTheLimitOfAName(t *testing.T) {
	excessLines := strings.Repeat("line\n", lineAllowance+60)
	expected := strings.Repeat("excess: line\n", lineAllowance) + "excess: dropped 60 lines\n"
	if lines := logged(excessLines, "excess", true); lines != expected {
		t.Errorf("the first output gave %q", lines)
	}
	// A second output of the name, such as the service's next start, finds the line allowance used up.
	if lines := logged(excessLines, "excess", true); lines != "excess: dropped 100 lines\n" {
		t.Errorf("the second output gave %q", lines)
	}
	if lines := logged(excessLines, "step", false); lines != strings.Repeat("step: line\n", lineAllowance+60) {
		t.Errorf("an output without a limit gave %d bytes", len(lines))
	}
}

func TestLinesLogsOneMoreLineAfterEachInterval(t *testing.T) {
	logged(strings.Repeat("line\n", lineAllowance), "waiting", true)
	lock.Lock()
	lineLimits["waiting"].counted = lineLimits["waiting"].counted.Add(-2 * lineInterval)
	lock.Unlock()
	if lines := logged("a\nb\nc\n", "waiting", true); lines != "waiting: a\nwaiting: b\nwaiting: dropped 1 lines\n" {
		t.Errorf("two intervals after the line allowance ran out, three lines gave %q", lines)
	}
}

func TestLinesLogsTheDroppedLinesOfANameThatGoesQuiet(t *testing.T) {
	usual := lineInterval
	lineInterval = 100 * time.Millisecond
	defer func() { lineInterval = usual }()
	childPipe, child := io.Pipe()
	var lines strings.Builder
	var linesLock sync.Mutex
	ended := make(chan struct{})
	go func() {
		Lines(childPipe, "quiet", true, func(name, line string) {
			linesLock.Lock()
			lines.WriteString(name + ": " + line + "\n")
			linesLock.Unlock()
		})
		close(ended)
	}()
	// The child keeps its pipe open and writes no further line.
	child.Write([]byte(strings.Repeat("line\n", lineAllowance+5)))
	expected := strings.Repeat("quiet: line\n", lineAllowance) + "quiet: dropped 5 lines\n"
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		linesLock.Lock()
		written := lines.String()
		linesLock.Unlock()
		if written == expected {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the open pipe gave %q in place of %q", written, expected)
		}
	}
	child.Close()
	<-ended
}
