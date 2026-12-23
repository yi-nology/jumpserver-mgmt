package repository

// The replay archive parser against the two layouts JumpServer uses:
// legacy .cast.gz, and the 5.x V5 manifest + .part.cast.gz segments written
// by KoKo pkg/replay (manifest type "asciicast" or "mp4").

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func makeTar(t *testing.T, members []struct {
	name string
	body []byte
}) *os.File {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, m := range members {
		if err := tw.WriteHeader(&tar.Header{Name: m.name, Mode: 0600, Size: int64(len(m.body))}); err != nil {
			t.Fatalf("header %s: %v", m.name, err)
		}
		if _, err := tw.Write(m.body); err != nil {
			t.Fatalf("write %s: %v", m.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	f, err := os.CreateTemp(t.TempDir(), "replay-*.tar")
	if err != nil {
		t.Fatalf("temp: %v", err)
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		t.Fatalf("write temp: %v", err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatalf("seek: %v", err)
	}
	return f
}

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write([]byte(s))
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip: %v", err)
	}
	return b.Bytes()
}

func TestCastTextReadsLegacyCastGz(t *testing.T) {
	cast := "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"$ ls\\r\\n\"]\n[0.2,\"o\",\"ok\\r\\n\"]\n"
	f := makeTar(t, []struct {
		name string
		body []byte
	}{
		{"sess1.cast.gz", gz(t, cast)},
		{"sess1.json", []byte(`{"id":"sess1"}`)},
	})
	text, err := castTextFromFile(f)
	if err != nil {
		t.Fatalf("castTextFromFile: %v", err)
	}
	if !strings.Contains(text, "$ ls") || !strings.Contains(text, "ok") {
		t.Errorf("text = %q, want the cast output", text)
	}
}

// The V5 layout: manifest first, then numbered gzip segments, each with a
// possible asciinema header; all segments concatenate in order.
func TestCastTextReadsV5PartArchive(t *testing.T) {
	manifest, _ := json.Marshal(map[string]any{
		"id": "sess5", "type": "asciicast", "files": []map[string]any{
			{"name": "sess5.0.part.cast.gz"}, {"name": "sess5.1.part.cast.gz"},
		},
	})
	part0 := "{\"version\":2}\n[0.0,\"o\",\"first part\\r\\n\"]\n"
	part1 := "{\"version\":2}\n[1.0,\"o\",\"second part\\r\\n\"]\n"
	f := makeTar(t, []struct {
		name string
		body []byte
	}{
		{"sess5.replay.json", manifest},
		{"sess5.0.part.cast.gz", gz(t, part0)},
		{"sess5.1.part.cast.gz", gz(t, part1)},
	})
	text, err := castTextFromFile(f)
	if err != nil {
		t.Fatalf("castTextFromFile: %v", err)
	}
	if !strings.Contains(text, "first part") || !strings.Contains(text, "second part") {
		t.Errorf("text = %q, want both parts concatenated", text)
	}
	if strings.Index(text, "first part") > strings.Index(text, "second part") {
		t.Errorf("text = %q, want segments in tar/manifest order", text)
	}
}

// A video recording is a real recording with no terminal text; say that,
// not "no .cast.gz member".
func TestCastTextReportsMp4ArchiveClearly(t *testing.T) {
	f := makeTar(t, []struct {
		name string
		body []byte
	}{
		{"sessv.replay.json", []byte(`{"id":"sessv","type":"mp4","files":[{"name":"sessv.0.part.mp4"}]}`)},
		{"sessv.0.part.mp4", []byte("not a cast")},
	})
	_, err := castTextFromFile(f)
	if err == nil {
		t.Fatal("an mp4 archive yielded text")
	}
	if !strings.Contains(err.Error(), "MP4 video") {
		t.Errorf("error = %v, want it to say the recording is MP4 video", err)
	}
}

// The parser streams lines: blank lines, a header line, non-output rows and
// a last row without a trailing newline are all handled.
func TestAsciinemaToTextEdgeCases(t *testing.T) {
	raw := "{\"version\":2}\n\n[0.1,\"i\",\"typed secret\"]\n[0.2,\"o\",\"visible\"]\nnot json\n[0.3,\"o\",\" tail\"]"
	got := AsciinemaToText([]byte(raw))
	if got != "visible tail" {
		t.Errorf("AsciinemaToText = %q, want %q", got, "visible tail")
	}
}

// A V5 part member that is not gzip-compressed (magic detection, not the
// file name) is still read as asciinema.
func TestCastTextReadsUncompressedPartMember(t *testing.T) {
	f := makeTar(t, []struct {
		name string
		body []byte
	}{
		{"sess6.replay.json", []byte(`{"id":"sess6","type":"asciicast","files":[{"name":"sess6.0.part.cast"}]}`)},
		{"sess6.0.part.cast", []byte("[0.0,\"o\",\"plain cast\\r\\n\"]\n")},
	})
	text, err := castTextFromFile(f)
	if err != nil {
		t.Fatalf("castTextFromFile: %v", err)
	}
	if !strings.Contains(text, "plain cast") {
		t.Errorf("text = %q, want the plain cast output", text)
	}
}
