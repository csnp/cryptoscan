// Copyright 2025-2026 CyberSecurity Nonprofit (CSNP)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// publicPageLine tells people, before they type, that an issue is public and
// where they can write in private.
const publicPageLine = "Everything you write here is public. Please do not include phone numbers, " +
	"email addresses, account numbers, or screenshots that show someone's personal details. " +
	"For private help, use the contact form at csnp.org/contact."

// A reporter opens an issue from a template, each template starts with that
// line, and the page that lists them links to the contact form. The page for
// contributors has the line too. The test knows templates in Markdown and one
// link, so an issue form or a second link needs a change here.
func TestIssuePagesNameThePrivatePath(t *testing.T) {
	root := filepath.Join("..", "..")
	pages := filepath.Join(root, ".github", "ISSUE_TEMPLATE")
	read := func(path string) string {
		t.Helper()
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(text), "\r\n", "\n")
	}

	type link struct{ Name, URL, About string }
	var chooser struct {
		BlankIssues bool   `yaml:"blank_issues_enabled"`
		Links       []link `yaml:"contact_links"`
	}
	chooser.BlankIssues = true // what a missing key means
	if err := yaml.Unmarshal([]byte(read(filepath.Join(pages, "config.yml"))), &chooser); err != nil {
		t.Fatal(err)
	}
	want := link{
		Name:  "Need help with a scam or a security problem?",
		URL:   "https://csnp.org/contact",
		About: "Issues here are public. Use our contact form for anything private.",
	}
	if chooser.BlankIssues || len(chooser.Links) != 1 || chooser.Links[0] != want {
		t.Errorf("config.yml: blank issues %v and links %+v, want no blank issues and the link %+v",
			chooser.BlankIssues, chooser.Links, want)
	}

	entries, err := os.ReadDir(pages)
	if err != nil {
		t.Fatal(err)
	}
	templates := 0
	for _, entry := range entries {
		if entry.Name() == "config.yml" {
			continue
		}
		templates++
		// The settings between the two "---" are not shown to a reporter. A
		// template is listed by its name and its about text, which stand there.
		head, shown, _ := strings.Cut(read(filepath.Join(pages, entry.Name())), "\n---\n")
		var settings struct{ Name, About string }
		if err := yaml.Unmarshal([]byte(head), &settings); err != nil {
			t.Errorf("%s: %v", entry.Name(), err)
		} else if !strings.HasPrefix(head, "---\n") || settings.Name == "" || settings.About == "" {
			t.Errorf("%s does not begin with a name and an about text between two lines \"---\"", entry.Name())
		}
		if first, _, _ := strings.Cut(shown, "\n"); first != publicPageLine {
			t.Errorf("%s: the first line that a reporter sees is %q, want %q", entry.Name(), first, publicPageLine)
		}
	}
	if templates == 0 {
		t.Error("there is no issue template, and no blank issue can be opened")
	}

	if n := strings.Count(read(filepath.Join(root, "CONTRIBUTING.md")), publicPageLine); n != 1 {
		t.Errorf("CONTRIBUTING.md has the line %d times, want once", n)
	}
}
