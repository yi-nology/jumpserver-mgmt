// Part of the management plane's repository over the JumpServer API.
//
// The transport and the parsing of the two response shapes v5 mixes live in
// jms-kit/pkg/jmsapi; what is here is the questions the tools ask and the
// resources they get back.
package repository

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/yi-nology/jumpserver-kit/pkg/jmsapi"
)

func (c *Client) SessionAssetIDs(ctx context.Context, ref string) ([]string, []map[string]any, error) {
	sessions, err := c.List(ctx, jmsapi.ResSessions)
	if err != nil {
		return nil, nil, err
	}
	low := strings.ToLower(strings.TrimSpace(ref))
	byID := map[string]map[string]string{}
	for _, s := range sessions {
		name := strings.ToLower(fmt.Sprint(jmsapi.AssetField(s, "name")))
		addr := strings.ToLower(fmt.Sprint(jmsapi.AssetField(s, "address")))
		if name != low && addr != low {
			continue
		}
		id := fmt.Sprint(jmsapi.AssetField(s, "id"))
		if id == "" || id == "<nil>" {
			continue
		}
		if _, ok := byID[id]; !ok {
			byID[id] = map[string]string{"name": name, "address": addr}
		}
	}
	ids := make([]string, 0, len(byID))
	meta := make([]map[string]any, 0, len(byID))
	for id, v := range byID {
		ids = append(ids, id)
		meta = append(meta, map[string]any{"id": id, "name": v["name"], "address": v["address"]})
	}
	slices.Sort(ids)
	slices.SortStableFunc(meta, func(a, b map[string]any) int {
		return strings.Compare(jmsapi.Str(a["id"]), jmsapi.Str(b["id"]))
	})
	return ids, meta, nil
}

func (c *Client) DownloadReplayText(ctx context.Context, sessionID string) (string, error) {
	// The archive is not JSON, so it goes through the binary fetch — which
	// also carries the credential's own header. Hand-building "Token "+token
	// here sent "Token " with an EMPTY key under a login credential (v4's
	// only option), and the 401 that came back was read as a tar stream and
	// reported "unexpected EOF" instead of a refused credential.
	//
	// STREAMED TO DISK, not held in memory: a long session's replay archive
	// reaches gigabytes, and evidence pulls run several of them in one tool
	// call — GetBinary would hold every one of them (plus the tar and cast
	// copies on top) in RAM at once. GetBinaryTo pipes the body straight
	// into a scratch file, deleted when this function returns; only the
	// (compressed-then-text) cast member inside is ever read whole.
	tmp, err := os.CreateTemp("", "jms-replay-*.tar")
	if err != nil {
		return "", fmt.Errorf("scratch file for replay: %w", err)
	}
	path := tmp.Name()
	defer func() { _ = tmp.Close(); _ = os.Remove(path) }()
	if _, err := c.GetBinaryTo(ctx, string(jmsapi.ResSessions)+sessionID+"/replay/download/", tmp); err != nil {
		return "", err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	return castTextFromFile(tmp)
}

// castTextFromFile walks a replay tar already on disk and returns the
// terminal text of its asciinema recording(s).
//
// Two archive layouts are handled:
//
//   - legacy (Core v2/v3/v4 uploads): one <session>.cast.gz asciinema member
//     plus a metadata json sidecar;
//   - JumpServer 5.x V5 recordings (KoKo pkg/replay manifest): a
//     <session>.replay.json manifest listing one or more
//     <session>.N.part.cast.gz segments (type "asciicast"). The segments are
//     concatenated in tar order; each is gzip-compressed (detected by magic,
//     not just the name) and may repeat the asciinema header line, which
//     AsciinemaToText skips.
//
// A manifest whose type is "mp4" (RDP / VNC / desktop recordings) carries no
// terminal text; it is reported as such instead of "no .cast.gz member", so
// the caller knows the recording exists and is a video.
//
// The tar itself is streamed from the file; a cast member is decompressed and
// read whole only at the text conversion, where the input is JSON lines a
// fraction of the archive size.
func castTextFromFile(f *os.File) (string, error) {
	tr := tar.NewReader(f)
	var b strings.Builder
	foundCast := false
	manifestType := ""
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("read replay tar: %w", err)
		}
		lower := strings.ToLower(hdr.Name)
		if strings.HasSuffix(lower, ".replay.json") {
			raw, err := io.ReadAll(io.LimitReader(tr, 1<<20))
			if err == nil {
				var m struct {
					Type string `json:"type"`
				}
				if json.Unmarshal(raw, &m) == nil && m.Type != "" {
					manifestType = strings.ToLower(m.Type)
				}
			}
			continue
		}
		if !strings.HasSuffix(lower, ".cast") && !strings.HasSuffix(lower, ".cast.gz") {
			continue
		}
		foundCast = true
		raw, err := readCastMember(tr)
		if err != nil {
			return "", fmt.Errorf("read cast member %s: %w", hdr.Name, err)
		}
		b.WriteString(AsciinemaToText(raw))
	}
	if foundCast {
		return b.String(), nil
	}
	if manifestType == "mp4" {
		return "", fmt.Errorf("recording is an MP4 video archive; terminal text is only available for asciicast recordings (open the video in JumpServer)")
	}
	return "", fmt.Errorf("no .cast.gz/.cast member in the replay archive")
}

// readCastMember decompresses one asciinema cast member when it starts with
// the gzip magic (the V5 part format is .part.cast.gz). Plain .cast members
// are returned as-is. Detection is by magic so a misnamed member still works.
func readCastMember(r io.Reader) ([]byte, error) {
	br := bufio.NewReader(r)
	magic, _ := br.Peek(2)
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("gunzip cast: %w", err)
		}
		raw, err := io.ReadAll(zr)
		_ = zr.Close()
		if err != nil {
			return nil, fmt.Errorf("read cast body: %w", err)
		}
		return raw, nil
	}
	raw, err := io.ReadAll(br)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func AsciinemaToText(raw []byte) string {
	// Stream line by line: strings.Split(string(raw)) copied the whole cast
	// into one string and then into a slice of every line before any row was
	// even parsed. bufio.Reader keeps memory bounded per line and handles a
	// final line without a newline as well.
	var b strings.Builder
	br := bufio.NewReader(bytes.NewReader(raw))
	for {
		line, err := br.ReadBytes('\n')
		line = bytes.TrimSpace(line)
		if len(line) > 0 {
			var row []json.RawMessage
			if json.Unmarshal(line, &row) == nil && len(row) >= 3 {
				var kind string
				if json.Unmarshal(row[1], &kind) == nil && kind == "o" {
					var data string
					if json.Unmarshal(row[2], &data) == nil {
						b.WriteString(data)
					}
				}
			}
		}
		if err != nil {
			break
		}
	}
	return b.String()
}
