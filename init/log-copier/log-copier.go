// Package logcopier copies the output of a child to the log, line by line, for the init and the subreaper.
package logcopier

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

const (
	// lineBytes is the length at which a line is cut. The rest of the line follows as the next line.
	lineBytes = 256
	// lineAllowance is the number of lines that a name logs at once.
	lineAllowance = 40
)

// lineInterval is the time after which a name that used up its lineAllowance logs one more line.
var lineInterval = 10 * time.Second

// A lineLimit holds what one name may still log, so every output of that name and each new start share it.
type lineLimit struct {
	lines            int
	counted          time.Time
	droppedLineCount int
}

var (
	lock       sync.Mutex
	lineLimits = map[string]*lineLimit{}
)

// Lines logs each line from the child's pipe under the name until the pipe ends or fails. With limitsLines
// set, it drops the lines beyond the name's limit and logs their number ahead of the name's next line,
// at the pipe's end, or a lineInterval after the first of them, whichever comes first.
func Lines(childPipe io.Reader, name string, limitsLines bool, log func(name, line string)) {
	lock.Lock()
	limit, known := lineLimits[name]
	if !known {
		limit = &lineLimit{lines: lineAllowance, counted: time.Now()}
		lineLimits[name] = limit
	}
	lock.Unlock()
	logDropped := func() {
		if limit.droppedLineCount > 0 {
			log(name, fmt.Sprintf("dropped %d lines", limit.droppedLineCount))
			limit.droppedLineCount = 0
		}
	}
	buffered := bufio.NewReaderSize(childPipe, lineBytes)
	for {
		// A full buffer without a line end is one cut of a longer line.
		line, err := buffered.ReadSlice('\n')
		if len(line) > 0 {
			lock.Lock()
			elapsedIntervals := int(time.Since(limit.counted) / lineInterval)
			limit.lines, limit.counted = min(lineAllowance, limit.lines+elapsedIntervals), limit.counted.Add(time.Duration(elapsedIntervals)*lineInterval)
			if !limitsLines || limit.lines > 0 {
				if limitsLines {
					limit.lines--
				}
				logDropped()
				log(name, strings.Map(func(character rune) rune {
					if character < ' ' && character != '\t' || character >= 0x7f && character <= 0x9f || character == '\uFFFD' {
						return '?'
					}
					return character
				}, strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")))
			} else {
				limit.droppedLineCount++
				// A name that goes quiet logs no next line, so the first dropped line of a count sets the time of its report.
				if limit.droppedLineCount == 1 {
					time.AfterFunc(lineInterval, func() {
						lock.Lock()
						logDropped()
						lock.Unlock()
					})
				}
			}
			lock.Unlock()
		}
		if err != nil && err != bufio.ErrBufferFull {
			lock.Lock()
			logDropped()
			lock.Unlock()
			return
		}
	}
}
