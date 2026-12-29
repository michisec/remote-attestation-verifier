package main

import (
	"fmt"
	"io"
	"strings"
	"unicode"
)

// printf is the only way attctl prints text. Everything that is inserted into the format is cleaned first,
// because much of it comes from the device or the verifier. Only %s and %v are useful here.
func printf(w io.Writer, format string, args ...any) {
	for i, arg := range args {
		args[i] = clean(fmt.Sprint(arg))
	}
	fmt.Fprintf(w, format, args...)
}

// clean removes control characters and invisible characters. With them a text could recolor or overwrite other
// lines in the terminal, or appear in a different order than it is written. Line breaks become spaces, so that
// a text cannot pretend to be a line of attctl.
func clean(text string) string {
	return strings.Map(func(r rune) rune { // invalid UTF-8 becomes U+FFFD
		switch {
		case r == '\n' || r == '\r' || r == '\t' || unicode.In(r, unicode.Zl, unicode.Zp):
			return ' '
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point):
			return -1
		}
		return r
	}, text)
}
