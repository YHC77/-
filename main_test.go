package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/grandcat/zeroconf"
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

func TestMergeServiceTypes(t *testing.T) {
	got := mergeServiceTypes(
		[]string{"_http._tcp.local", "_airplay._tcp", "invalid"},
		[]string{"_http._tcp", "_qdiscover._tcp"},
	)
	want := []string{"_airplay._tcp", "_http._tcp", "_qdiscover._tcp"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("unexpected merged service types: got %v want %v", got, want)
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
			IP:          "192.168.1.10",
			Host:        "slw-nas.local",
			IPv4:        "192.168.1.10",
			Port:        5000,
			Hostname:    "slw-nas.local",
			TTL:         10,
			TXT:         []string{"path=/"},
		}},
		Answers: Answers{PTR: []string{"_http._tcp.local"}},
	}
	out := formatText(r)
	for _, needle := range []string{"services:", "5000/tcp http:", "IP=192.168.1.10", "Host=slw-nas.local", "path=/", "Banner:", "path=/", "answers:", "PTR:"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected output to contain %q", needle)
		}
	}
}

func TestAssetJSONIncludesRequiredSurveyFields(t *testing.T) {
	asset := Asset{
		ServiceName: "qdiscover",
		Name:        "slw-nas",
		IP:          "192.168.1.10",
		Host:        "slw-nas.local",
		Port:        5000,
		Banner: map[string]string{
			"accessType": "https",
			"model":      "TS-X64",
		},
	}

	raw, err := json.Marshal(asset)
	if err != nil {
		t.Fatalf("marshal asset: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal asset: %v", err)
	}
	for _, key := range []string{"ip", "port", "host", "banner"} {
		if _, ok := got[key]; !ok {
			t.Fatalf("expected json field %q in %s", key, raw)
		}
	}
}

func TestBuildAssetPopulatesRequiredSurveyFields(t *testing.T) {
	entry := zeroconf.NewServiceEntry("slw-nas", "_http._tcp", "local.")
	entry.HostName = "slw-nas.local."
	entry.Port = 5000
	entry.Text = []string{"path=/"}
	entry.TTL = 10

	asset := buildAsset("_http._tcp", entry, "192.168.1.10", "fe80::265e:beff:fe69:a313")
	if asset.IP != "192.168.1.10" {
		t.Fatalf("expected preferred ip, got %q", asset.IP)
	}
	if asset.Host != "slw-nas.local" {
		t.Fatalf("expected normalized host, got %q", asset.Host)
	}
	if asset.Banner["path"] != "/" {
		t.Fatalf("expected parsed banner path, got %q", asset.Banner["path"])
	}
}

func TestFormatTextRequiredSampleDepth(t *testing.T) {
	r := Result{
		Services: []Asset{
			{
				ServiceType: "_workstation._tcp",
				ServiceName: "workstation",
				Name:        "slw-nas [24:5e:be:69:a3:13]",
				IP:          "192.168.1.10",
				Host:        "slw-nas.local",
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
				IP:          "192.168.1.10",
				Host:        "slw-nas.local",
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
				IP:          "192.168.1.10",
				Host:        "slw-nas.local",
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
				IP:          "192.168.1.10",
				Host:        "slw-nas.local",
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
				IP:          "192.168.1.10",
				Host:        "slw-nas.local",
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
		"Banner:",
		"accessType=https",
		"accessPort=86",
		"displayModel=TS-464C",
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
