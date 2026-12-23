package repository

import (
	"strings"
	"testing"
)

func benchAsciinemaInput() []byte {
	var b strings.Builder
	b.WriteString("{\"version\":2,\"width\":80,\"height\":24}\n")
	for i := 0; i < 2000; i++ {
		b.WriteString("[0.1,\"o\",\"line of terminal output with some text \\r\\n\"]\n")
	}
	return []byte(b.String())
}

func BenchmarkAsciinemaToText(b *testing.B) {
	raw := benchAsciinemaInput()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := AsciinemaToText(raw)
		if len(out) == 0 {
			b.Fatal("empty output")
		}
	}
}
