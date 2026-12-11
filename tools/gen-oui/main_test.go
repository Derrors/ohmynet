package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
)

func TestParseIEEECSVAndEncodeDeterministic(t *testing.T) {
	malCSV := strings.Join([]string{
		"Registry,Assignment,Organization Name,Organization Address",
		"MA-L,00005E,IANA,Marina del Rey CA US",
		`MA-L,001A2B,"Example\tCorp, Inc.","123 Example St"`,
		"MA-L,BADLEN,Ignored Corp,Addr",
		"MA-L,001122,,Empty Vendor Ignored",
	}, "\n")
	mamCSV := strings.Join([]string{
		"Registry,Assignment,Organization Name,Organization Address",
		"MA-M,00005E1,Example MA-M Division,Addr",
	}, "\n")
	masCSV := strings.Join([]string{
		"Registry,Assignment,Organization Name,Organization Address",
		"MA-S,00005E123,Example MA-S Unit,Addr",
	}, "\n")

	mal, err := ParseIEEECSV(strings.NewReader(malCSV), 6)
	if err != nil {
		t.Fatalf("ParseIEEECSV MA-L: %v", err)
	}
	if len(mal) != 2 {
		t.Fatalf("expected 2 valid MA-L entries, got %+v", mal)
	}

	mam, err := ParseIEEECSV(strings.NewReader(mamCSV), 7)
	if err != nil {
		t.Fatalf("ParseIEEECSV MA-M: %v", err)
	}
	mas, err := ParseIEEECSV(strings.NewReader(masCSV), 9)
	if err != nil {
		t.Fatalf("ParseIEEECSV MA-S: %v", err)
	}

	b1, total1, err := MergeAndEncodeEntries(mal, mam, mas)
	if err != nil {
		t.Fatalf("MergeAndEncodeEntries 1: %v", err)
	}
	b2, total2, err := MergeAndEncodeEntries(mas, mal, mam)
	if err != nil {
		t.Fatalf("MergeAndEncodeEntries 2: %v", err)
	}
	if total1 != 4 || total2 != 4 {
		t.Fatalf("expected 4 total entries, got %d / %d", total1, total2)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("expected deterministic gzip output regardless of group order")
	}

	gr, err := gzip.NewReader(bytes.NewReader(b1))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	raw, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil {
		t.Fatalf("read gunzip: %v", err)
	}
	got := string(raw)
	if !strings.Contains(got, "00005E\tIANA\n") ||
		!strings.Contains(got, "00005E1\tExample MA-M Division\n") ||
		!strings.Contains(got, "00005E123\tExample MA-S Unit\n") {
		t.Fatalf("unexpected encoded TSV:\n%s", got)
	}
}
