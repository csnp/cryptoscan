// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package strength_test

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/csnp/cryptoscan/pkg/strength"
)

const fieldsPage = "../../docs/cbom-fields.md"

var codeSpan = regexp.MustCompile("`([^`]+)`")

// tableRows returns the rows of the table in page whose header row is header,
// each as its cells.
func tableRows(t *testing.T, page, header string) [][]string {
	t.Helper()
	_, after, found := strings.Cut(page, header+"\n")
	if !found {
		t.Fatalf("%s has no table with the header %s", fieldsPage, header)
	}
	var rows [][]string
	for i, line := range strings.Split(after, "\n") {
		if !strings.HasPrefix(line, "|") {
			break
		}
		if i == 0 { // the separator
			continue
		}
		cells := strings.Split(strings.Trim(line, "| "), "|")
		for j := range cells {
			cells[j] = strings.TrimSpace(cells[j])
		}
		rows = append(rows, cells)
	}
	return rows
}

// The page that documents the CBOM gives every level the reports carry, with
// the same values and sources, and every name that gets none.
func TestFieldsPageListsEveryLevel(t *testing.T) {
	content, err := os.ReadFile(fieldsPage)
	if err != nil {
		t.Fatal(err)
	}
	page := string(content)

	documented := map[string]bool{}
	for _, cells := range tableRows(t, page, "| Algorithm | Classical bits | NIST category | Source |") {
		if len(cells) != 4 {
			t.Fatalf("row %v has %d cells, want 4", cells, len(cells))
		}
		for _, name := range codeSpan.FindAllStringSubmatch(cells[0], -1) {
			level, ok := strength.Levels[name[1]]
			if !ok {
				t.Errorf("the page gives %s a level, and levels has none", name[1])
				continue
			}
			documented[name[1]] = true
			bits, source := "none", level.CategorySource
			if level.ClassicalBits > 0 {
				bits = strconv.Itoa(level.ClassicalBits)
				source = "Bits: " + level.ClassicalBitsSource + ". Category: " + level.CategorySource
			}
			if cells[1] != bits || cells[2] != strconv.Itoa(level.Category) || cells[3] != source {
				t.Errorf("the page has %s | %s | %s | %s\nlevels has   %s | %s | %d | %s",
					name[1], cells[1], cells[2], cells[3], name[1], bits, level.Category, source)
			}
		}
	}
	for name := range strength.Levels {
		if !documented[name] {
			t.Errorf("the page does not list the level of %s", name)
		}
	}

	explained := map[string]bool{}
	for _, cells := range tableRows(t, page, "| Algorithm | Why it has no level |") {
		for _, name := range codeSpan.FindAllStringSubmatch(cells[0], -1) {
			explained[name[1]] = true
			if _, ok := strength.NoLevel[name[1]]; !ok {
				t.Errorf("the page says %s has no level, and noLevel does not have it", name[1])
			}
		}
	}
	for name := range strength.NoLevel {
		if !explained[name] {
			t.Errorf("the page does not say why %s has no level", name)
		}
	}
}
