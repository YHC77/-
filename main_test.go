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

func TestParseBannerDeepQDiscoverTXT(t *testing.T) {
	banner := parseBanner([]string{
		"accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214",
	})

	want := map[string]string{
		"accessType":   "https",
		"accessPort":   "86",
		"model":        "TS-X64",
		"displayModel": "TS-464C",
		"fwVer":        "5.2.9",
		"fwBuildNum":   "20260214",
	}
	for key, value := range want {
		if banner[key] != value {
			t.Fatalf("expected %s=%q, got %q", key, value, banner[key])
		}
	}
}

func TestParseBannerKeepsCommaInSingleValue(t *testing.T) {
	banner := parseBanner([]string{"note=a,b"})
	if banner["note"] != "a,b" {
		t.Fatalf("expected note to keep comma value, got %q", banner["note"])
	}
	if _, ok := banner["b"]; ok {
		t.Fatal("did not expect non key-value comma segment to become a banner key")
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

func TestFormatTextRequiredSampleDepth(t *testing.T) {
	r := Result{
		Services: []Asset{
			{
				ServiceType: "_workstation._tcp",
				ServiceName: "workstation",
				Name:        "slw-nas [24:5e:be:69:a3:13]",
				IPv4:        "192.168.1.10",
				IPv6:        "fe80::265e:beff:fe69:a313",
				Port:        9,
				Hostname:    "slw-nas.local",
				TTL:         10,
			},
			{
				ServiceType: "_http._tcp",
				ServiceName: "http",
				Name:        "slw-nas",
				IPv4:        "192.168.1.10",
				IPv6:        "fe80::265e:beff:fe69:a313",
				Port:        5000,
				Hostname:    "slw-nas.local",
				TTL:         10,
				TXT:         []string{"path=/"},
			},
			{
				ServiceType: "_qdiscover._tcp",
				ServiceName: "qdiscover",
				Name:        "slw-nas",
				IPv4:        "192.168.1.10",
				IPv6:        "fe80::265e:beff:fe69:a313",
				Port:        5000,
				Hostname:    "slw-nas.local",
				TTL:         10,
				TXT:         []string{"accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214"},
			},
			{
				ServiceType: "_device-info._tcp",
				ServiceName: "device-info",
				Name:        "slw-nas(AFP)",
				IPv4:        "192.168.1.10",
				IPv6:        "fe80::265e:beff:fe69:a313",
				Hostname:    "slw-nas.local",
				TTL:         10,
				TXT:         []string{"model=Xserve"},
			},
			{
				ServiceType: "_afpovertcp._tcp",
				ServiceName: "afpovertcp",
				Name:        "slw-nas(AFP)",
				IPv4:        "192.168.1.10",
				IPv6:        "fe80::265e:beff:fe69:a313",
				Port:        548,
				Hostname:    "slw-nas.local",
				TTL:         10,
			},
		},
		Answers: Answers{PTR: []string{
			"_workstation._tcp.local",
			"_http._tcp.local",
			"_smb._tcp.local",
			"_qdiscover._tcp.local",
			"_device-info._tcp.local",
			"_afpovertcp._tcp.local",
		}},
	}

	out := formatText(r)
	for _, needle := range []string{
		"9/tcp workstation:",
		"Name=slw-nas [24:5e:be:69:a3:13]",
		"5000/tcp http:",
		"path=/",
		"5000/tcp qdiscover:",
		"accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214",
		"device-info:",
		"model=Xserve",
		"548/tcp afpovertcp:",
		"_qdiscover._tcp.local",
	} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected sample-style output to contain %q\noutput:\n%s", needle, out)
		}
	}
}
