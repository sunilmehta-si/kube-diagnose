package collect

import (
	"regexp"
	"slices"
	"strings"
)

// Python prints an exception raised from another as two tracebacks, the first cause on top and each with a few lines
// per call, so the tail of the log often begins in the middle of the second and says only how the library summed the
// fault up: "An error happened while trying to locate the file on the Hub", and not the 429 it is about.
var (
	// A server that starts processes of its own may put their name before each line, as vLLM does.
	reProcess   = regexp.MustCompile(`^\([\w-]+ pid=\d+\) ?`)
	reTraceback = regexp.MustCompile(`^\s*Traceback \(most recent call last\):`)
	reFrame     = regexp.MustCompile(`^\s+File "[^"]+", line \d+`)
	reException = regexp.MustCompile(`^[A-Za-z_][\w.]*(?:Error|Exception|Exit|Interrupt|Timeout)(?::|$)`)
	reChained   = regexp.MustCompile(`^(?:The above exception was the direct cause of the following exception|During handling of the above exception, another exception occurred):`)
)

// causeLines is how much of the exception above is kept: its name, its message and where it happened fit.
const causeLines = 8

func unprefixed(line string) string { return line[len(reProcess.FindString(line)):] }

// startsInTraceback reports whether a log's tail begins with a traceback or inside one, or right below one that led to
// another.
func startsInTraceback(tail []string) bool {
	for i, l := range tail {
		l = unprefixed(l)
		if reTraceback.MatchString(l) {
			return i == 0
		}
		if reFrame.MatchString(l) || reChained.MatchString(l) {
			return true
		}
	}
	return false
}

// causeAbove returns the lines of longer, a log read from further up, that belong above the tail: the exception which
// the tail's traceback says it was raised from. It returns none when longer does not end as the tail does, since the
// container has then started again between the two reads.
func causeAbove(longer, tail []string) []string {
	start := len(longer) - len(tail)
	if start <= 0 || !slices.Equal(longer[start:], tail) {
		return nil
	}
	// The sentence between the tail's first traceback and the one above it.
	at := -1
	for i, l := range longer {
		l = unprefixed(l)
		if i > start && reTraceback.MatchString(l) {
			break
		}
		if reChained.MatchString(l) {
			at = i
		}
	}
	if at < 0 {
		return nil
	}
	// Up to the line with the exception's name. An exception a library kept and raised later can come without a
	// traceback of its own, right below what the program logged before it.
	first := at
	for first > 0 && !reException.MatchString(unprefixed(longer[first])) {
		l := unprefixed(longer[first-1])
		if strings.HasPrefix(l, " ") || reTraceback.MatchString(l) {
			break
		}
		first--
	}
	if first >= start {
		return nil // the tail holds all of it
	}
	cause := longer[first:min(at, start)]
	if len(cause) > causeLines {
		cause = cause[:causeLines]
	}
	if len(cause) > 0 && at < start {
		cause = append(slices.Clone(cause), longer[at])
	}
	return cause
}
