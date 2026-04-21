package main

import (
	"strings"
	"testing"
)

func TestParsePortRange(t *testing.T) {
	ports, err := parsePortRange("1-3,445,5000")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	for _, p := range []int{1, 2, 3, 445, 5000} {
		if _, ok := ports[p]; !ok {
			t.Fatalf("expected port %d in set", p)
		}
	}
}

func TestParsePortRangeInvalid(t *testing.T) {
	_, err := parsePortRange("70000")
	if err == nil {
		t.Fatal("expected error for invalid port")
	}
}

func TestNormalizeServiceType(t *testing.T) {
	got := normalizeServiceType("_http._tcp.local.")
	if got != "_http._tcp" {
		t.Fatalf("unexpected service type: %s", got)
	}
}

func TestServiceLabel(t *testing.T) {
	if got := serviceLabel("_device-info._tcp"); got != "device-info" {
		t.Fatalf("unexpected label: %s", got)
	}
}

func TestParseBanner(t *testing.T) {
	banner := parseBanner([]string{"path=/", "model=TS-464C", "flag"})
	if banner["path"] != "/" {
		t.Fatalf("expected path=/, got: %q", banner["path"])
	}
	if banner["model"] != "TS-464C" {
		t.Fatalf("expected model=TS-464C, got: %q", banner["model"])
	}
	if _, ok := banner["flag"]; !ok {
		t.Fatal("expected flag key in banner")
	}
}

func TestFormatText(t *testing.T) {
	r := Result{
		Services: []Asset{{
			ServiceName: "http",
			Name:        "slw-nas",
			IPv4:        "192.168.1.10",
			Port:        5000,
			Hostname:    "slw-nas.local",
			TTL:         10,
			TXT:         []string{"path=/"},
		}},
		Answers: Answers{PTR: []string{"_http._tcp.local"}},
	}
	out := formatText(r)
	for _, needle := range []string{"services:", "5000/tcp http:", "path=/", "answers:", "PTR:"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected output to contain %q", needle)
		}
	}
}
