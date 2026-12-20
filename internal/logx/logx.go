// Package logx is a tiny leveled logger used by the CLI.
package logx

import (
	"fmt"
	"os"
	"sync"
	"time"
)

var (
	mu      sync.Mutex
	Verbose bool
	Quiet   bool
	// NoColor disables ANSI color output. Auto-detected (NO_COLOR env var,
	// TERM=dumb, or stderr not being a terminal - e.g. redirected to a file
	// or piped) but can also be forced on via the CLI's -no-color flag.
	NoColor bool
)

const (
	ansiReset = "\033[0m"
	ansiDim   = "\033[2m"
	// Primary accent, 24-bit color - #4b0082 (indigo/purple).
	ansiPurple = "\033[38;2;75;0;130m"
	// Warnings/errors - a strong, bold red.
	ansiRed   = "\033[1;38;2;220;20;20m"
	ansiCyan  = "\033[36m"
	ansiGreen = "\033[32m"
)

func init() {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		NoColor = true
		return
	}
	fi, err := os.Stderr.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		NoColor = true // not a terminal (redirected/piped) - plain text travels better
	}
}

func paint(s, code string) string {
	if NoColor || code == "" {
		return s
	}
	return code + s + ansiReset
}

func out(prefix, code, format string, a ...any) {
	mu.Lock()
	defer mu.Unlock()
	ts := paint(time.Now().Format("15:04:05"), ansiDim)
	fmt.Fprintf(os.Stderr, "%s %s %s\n", ts, paint(prefix, code), fmt.Sprintf(format, a...))
}

// Infof prints a normal progress message.
func Infof(format string, a ...any) {
	if !Quiet {
		out("[INFO]", ansiPurple, format, a...)
	}
}

// Okf prints a successful result (a phase or the whole scan finishing cleanly).
func Okf(format string, a ...any) {
	if !Quiet {
		out("[OK]", ansiGreen, format, a...)
	}
}

// Warnf prints a warning.
func Warnf(format string, a ...any) { out("[WARN]", ansiRed, format, a...) }

// Errorf prints a hard error (distinct from Warnf: this means the run
// failed or is about to).
func Errorf(format string, a ...any) { out("[ERROR]", ansiRed, format, a...) }

// Debugf prints only when -v is set.
func Debugf(format string, a ...any) {
	if Verbose {
		out("[DEBUG]", ansiCyan, format, a...)
	}
}

// Banner prints s verbatim (no timestamp/prefix, since it's decorative -
// meant for the startup ASCII art), colored in the primary accent unless
// colors are disabled or -q was passed. A blank line is printed before and
// after so the art has breathing room instead of hugging the prompt/usage
// text above and below it.
func Banner(s string, extra ...string) {
	if Quiet {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	if NoColor {
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, s)
		for _, l := range extra {
			fmt.Fprintln(os.Stderr, l)
		}
		fmt.Fprintln(os.Stderr)
		return
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, ansiPurple+s+ansiReset)
	for _, l := range extra {
		fmt.Fprintln(os.Stderr, ansiDim+l+ansiReset)
	}
	fmt.Fprintln(os.Stderr)
}
