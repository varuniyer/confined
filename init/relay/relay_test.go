package relay

import (
	"strings"
	"testing"
)

func logged(output, name string, limited bool) string {
	var lines strings.Builder
	Lines(strings.NewReader(output), name, limited, func(name, line string) { lines.WriteString(name + ": " + line + "\n") })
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
	flood := strings.Repeat("line\n", burstLines+60)
	expected := strings.Repeat("flooding: line\n", burstLines) + "flooding: dropped 60 lines\n"
	if lines := logged(flood, "flooding", true); lines != expected {
		t.Errorf("the first output gave %q", lines)
	}
	// A second output of the name, such as the service's next start, finds the burst used up.
	if lines := logged(flood, "flooding", true); lines != "flooding: dropped 100 lines\n" {
		t.Errorf("the second output gave %q", lines)
	}
	if lines := logged(flood, "step", false); lines != strings.Repeat("step: line\n", burstLines+60) {
		t.Errorf("an output without a limit gave %d bytes", len(lines))
	}
}

func TestLinesLogsOneMoreLineAfterEachInterval(t *testing.T) {
	logged(strings.Repeat("line\n", burstLines), "waiting", true)
	lock.Lock()
	lineLimits["waiting"].counted = lineLimits["waiting"].counted.Add(-2 * lineInterval)
	lock.Unlock()
	if lines := logged("a\nb\nc\n", "waiting", true); lines != "waiting: a\nwaiting: b\nwaiting: dropped 1 lines\n" {
		t.Errorf("two intervals after the burst, three lines gave %q", lines)
	}
}
