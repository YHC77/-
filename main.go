package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/grandcat/zeroconf"
)

var fallbackServiceTypes = []string{
	"_workstation._tcp",
	"_http._tcp",
	"_smb._tcp",
	"_qdiscover._tcp",
	"_device-info._tcp",
	"_afpovertcp._tcp",
}

type Config struct {
	CIDR    string
	Ports   string
	Timeout time.Duration
	Output  string
}

type Asset struct {
	ServiceType string            `json:"serviceType"`
	ServiceName string            `json:"serviceName"`
	Name        string            `json:"name"`
	IP          string            `json:"ip"`
	Host        string            `json:"host"`
	Hostname    string            `json:"hostname"`
	IPv4        string            `json:"ipv4"`
	IPv6        string            `json:"ipv6"`
	Port        int               `json:"port"`
	TTL         uint32            `json:"ttl"`
	TXT         []string          `json:"txt"`
	Banner      map[string]string `json:"banner"`
}

type Answers struct {
	PTR []string `json:"PTR"`
}

type Result struct {
	Services []Asset `json:"services"`
	Answers  Answers `json:"answers"`
}

func main() {
	cfg, err := parseFlags()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	_, ipNet, err := net.ParseCIDR(cfg.CIDR)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid --cidr: %v\n", err)
		os.Exit(2)
	}

	ports, err := parsePortRange(cfg.Ports)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid --ports: %v\n", err)
		os.Exit(2)
	}

	result, err := runDiscovery(cfg.Timeout, ipNet, ports)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	switch cfg.Output {
	case "text":
		fmt.Print(formatText(result))
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			fmt.Fprintf(os.Stderr, "error: encode output: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "error: unsupported output format %q\n", cfg.Output)
		os.Exit(2)
	}
}

func parseFlags() (Config, error) {
	var cfg Config
	flag.StringVar(&cfg.CIDR, "cidr", "", "target IPv4/IPv6 CIDR, e.g. 192.168.1.0/24")
	flag.StringVar(&cfg.Ports, "ports", "", "target ports, e.g. 1-1024,445,5000")
	flag.DurationVar(&cfg.Timeout, "timeout", 5*time.Second, "discovery timeout for each browse")
	flag.StringVar(&cfg.Output, "output", "text", "output format: text|json")
	flag.Parse()

	if strings.TrimSpace(cfg.CIDR) == "" {
		return Config{}, errors.New("--cidr is required")
	}
	if strings.TrimSpace(cfg.Ports) == "" {
		return Config{}, errors.New("--ports is required")
	}
	if cfg.Timeout <= 0 {
		return Config{}, errors.New("--timeout must be positive")
	}
	cfg.Output = strings.ToLower(strings.TrimSpace(cfg.Output))
	if cfg.Output != "text" && cfg.Output != "json" {
		return Config{}, errors.New("--output must be one of: text, json")
	}
	return cfg, nil
}

func runDiscovery(timeout time.Duration, ipNet *net.IPNet, portSet map[int]struct{}) (Result, error) {
	resolver, err := zeroconf.NewResolver(nil)
	if err != nil {
		return Result{}, fmt.Errorf("create mdns resolver: %w", err)
	}

	serviceTypes := mergeServiceTypes(discoverServiceTypes(resolver, timeout), fallbackServiceTypes)

	result := Result{}
	result.Answers.PTR = make([]string, 0, len(serviceTypes))
	for _, s := range serviceTypes {
		result.Answers.PTR = append(result.Answers.PTR, ensureLocalSuffix(s))
	}
	sort.Strings(result.Answers.PTR)

	assets := map[string]Asset{}
	for _, serviceType := range serviceTypes {
		browseResolver, err := zeroconf.NewResolver(nil)
		if err != nil {
			return Result{}, fmt.Errorf("create mdns browse resolver: %w", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		entries := make(chan *zeroconf.ServiceEntry)
		err = browseResolver.Browse(ctx, serviceType, "local.", entries)
		if err != nil {
			cancel()
			continue
		}

		for {
			select {
			case <-ctx.Done():
				cancel()
				goto nextService
			case entry := <-entries:
				if entry == nil {
					continue
				}
				if _, ok := portSet[entry.Port]; !ok {
					continue
				}
				ipv4s, ipv6s := entryIPs(ctx, entry)
				for _, ip := range ipv4s {
					if !ipNet.Contains(ip) {
						continue
					}
					asset := buildAsset(serviceType, entry, ip.String(), firstIPv6(ipv6s))
					key := fmt.Sprintf("%s|%d|%s", asset.IPv4, asset.Port, asset.ServiceType)
					assets[key] = asset
				}
				for _, ip := range ipv6s {
					if !ipNet.Contains(ip) {
						continue
					}
					asset := buildAsset(serviceType, entry, firstIPv4(ipv4s), ip.String())
					key := fmt.Sprintf("%s|%d|%s", asset.IPv6, asset.Port, asset.ServiceType)
					assets[key] = asset
				}
			}
		}
	nextService:
	}

	result.Services = make([]Asset, 0, len(assets))
	for _, v := range assets {
		result.Services = append(result.Services, v)
	}
	sort.Slice(result.Services, func(i, j int) bool {
		if result.Services[i].Port != result.Services[j].Port {
			return result.Services[i].Port < result.Services[j].Port
		}
		if result.Services[i].ServiceName != result.Services[j].ServiceName {
			return result.Services[i].ServiceName < result.Services[j].ServiceName
		}
		if result.Services[i].IPv4 != result.Services[j].IPv4 {
			return result.Services[i].IPv4 < result.Services[j].IPv4
		}
		return result.Services[i].IPv6 < result.Services[j].IPv6
	})

	return result, nil
}

func discoverServiceTypes(resolver *zeroconf.Resolver, timeout time.Duration) []string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	entries := make(chan *zeroconf.ServiceEntry)
	if err := resolver.Browse(ctx, "_services._dns-sd._udp", "local.", entries); err != nil {
		return nil
	}

	set := map[string]struct{}{}
	for {
		select {
		case <-ctx.Done():
			list := make([]string, 0, len(set))
			for s := range set {
				list = append(list, s)
			}
			sort.Strings(list)
			return list
		case entry := <-entries:
			if entry == nil {
				continue
			}
			serviceType := normalizeServiceType(entry.Instance)
			if serviceType == "" {
				serviceType = normalizeServiceType(entry.Service)
			}
			if serviceType != "" {
				set[serviceType] = struct{}{}
			}
		}
	}
}

func mergeServiceTypes(lists ...[]string) []string {
	set := map[string]struct{}{}
	for _, list := range lists {
		for _, serviceType := range list {
			serviceType = normalizeServiceType(serviceType)
			if serviceType == "" {
				continue
			}
			set[serviceType] = struct{}{}
		}
	}

	result := make([]string, 0, len(set))
	for serviceType := range set {
		result = append(result, serviceType)
	}
	sort.Strings(result)
	return result
}

func buildAsset(serviceType string, entry *zeroconf.ServiceEntry, ipv4, ipv6 string) Asset {
	txt := append([]string{}, entry.Text...)
	banner := parseBanner(txt)
	hostname := strings.TrimSuffix(entry.HostName, ".")
	return Asset{
		ServiceType: normalizeServiceType(serviceType),
		ServiceName: serviceLabel(serviceType),
		Name:        entry.Instance,
		IP:          preferredIP(ipv4, ipv6),
		Host:        preferredHost(hostname, entry.Instance),
		Hostname:    hostname,
		IPv4:        ipv4,
		IPv6:        ipv6,
		Port:        entry.Port,
		TTL:         entry.TTL,
		TXT:         txt,
		Banner:      banner,
	}
}

func entryIPs(ctx context.Context, entry *zeroconf.ServiceEntry) ([]net.IP, []net.IP) {
	ipv4s := append([]net.IP{}, entry.AddrIPv4...)
	ipv6s := append([]net.IP{}, entry.AddrIPv6...)
	if len(ipv4s)+len(ipv6s) > 0 {
		return ipv4s, ipv6s
	}

	host := strings.TrimSuffix(strings.TrimSpace(entry.HostName), ".")
	if host == "" {
		return ipv4s, ipv6s
	}
	lookupCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()

	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		return ipv4s, ipv6s
	}
	for _, addr := range addrs {
		ip := addr.IP
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			ipv4s = append(ipv4s, ip)
			continue
		}
		ipv6s = append(ipv6s, ip)
	}
	return ipv4s, ipv6s
}

func parseBanner(txt []string) map[string]string {
	banner := map[string]string{}
	for _, item := range txt {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !parseBannerKVList(item, banner) {
			banner[item] = ""
		}
	}
	return banner
}

func parseBannerKVList(item string, banner map[string]string) bool {
	fields := strings.Split(item, ",")
	if len(fields) > 1 {
		allKV := true
		for _, field := range fields {
			if _, _, ok := strings.Cut(strings.TrimSpace(field), "="); !ok {
				allKV = false
				break
			}
		}
		if allKV {
			for _, field := range fields {
				addBannerKV(field, banner)
			}
			return true
		}
	}
	return addBannerKV(item, banner)
}

func addBannerKV(item string, banner map[string]string) bool {
	k, v, ok := strings.Cut(strings.TrimSpace(item), "=")
	if !ok {
		return false
	}
	k = strings.TrimSpace(k)
	if k == "" {
		return false
	}
	banner[k] = strings.TrimSpace(v)
	return true
}

func parsePortRange(raw string) (map[int]struct{}, error) {
	result := map[int]struct{}{}
	parts := strings.Split(raw, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.Split(part, "-")
			if len(bounds) != 2 {
				return nil, fmt.Errorf("invalid range %q", part)
			}
			start, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid range start %q", part)
			}
			end, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid range end %q", part)
			}
			if start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("range out of bounds %q", part)
			}
			for p := start; p <= end; p++ {
				result[p] = struct{}{}
			}
			continue
		}

		port, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("port out of bounds %d", port)
		}
		result[port] = struct{}{}
	}
	if len(result) == 0 {
		return nil, errors.New("no valid ports provided")
	}
	return result, nil
}

func serviceLabel(serviceType string) string {
	serviceType = normalizeServiceType(serviceType)
	trimmed := strings.TrimPrefix(serviceType, "_")
	parts := strings.Split(trimmed, "._")
	if len(parts) > 0 {
		return strings.TrimSpace(parts[0])
	}
	return strings.TrimSpace(trimmed)
}

func normalizeServiceType(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimSuffix(raw, ".")
	raw = strings.TrimSuffix(raw, ".local")
	raw = strings.TrimSuffix(raw, ".local")
	if !strings.HasPrefix(raw, "_") {
		return ""
	}
	if !strings.Contains(raw, "._tcp") && !strings.Contains(raw, "._udp") {
		return ""
	}
	return raw
}

func ensureLocalSuffix(serviceType string) string {
	serviceType = normalizeServiceType(serviceType)
	if serviceType == "" {
		return ""
	}
	return serviceType + ".local"
}

func firstIPv4(ips []net.IP) string {
	if len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}

func firstIPv6(ips []net.IP) string {
	if len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}

func preferredIP(ipv4, ipv6 string) string {
	if strings.TrimSpace(ipv4) != "" {
		return ipv4
	}
	return ipv6
}

func preferredHost(hostname, name string) string {
	if strings.TrimSpace(hostname) != "" {
		return hostname
	}
	return name
}

func formatText(result Result) string {
	var b strings.Builder
	b.WriteString("services:\n")
	for _, s := range result.Services {
		proto := serviceProtocol(s.ServiceType)
		if s.Port > 0 {
			fmt.Fprintf(&b, "%d/%s %s:\n", s.Port, proto, s.ServiceName)
		} else {
			fmt.Fprintf(&b, "%s:\n", s.ServiceName)
		}
		fmt.Fprintf(&b, "Name=%s\n", s.Name)
		fmt.Fprintf(&b, "IP=%s\n", valueOrDash(preferredIP(s.IP, preferredIP(s.IPv4, s.IPv6))))
		fmt.Fprintf(&b, "Host=%s\n", valueOrDash(preferredHost(s.Host, s.Hostname)))
		fmt.Fprintf(&b, "IPv4=%s\n", valueOrDash(s.IPv4))
		fmt.Fprintf(&b, "IPv6=%s\n", valueOrDash(s.IPv6))
		fmt.Fprintf(&b, "Hostname=%s\n", valueOrDash(s.Hostname))
		fmt.Fprintf(&b, "TTL=%d\n", s.TTL)
		for _, txt := range s.TXT {
			if strings.TrimSpace(txt) == "" {
				continue
			}
			fmt.Fprintf(&b, "%s\n", txt)
		}
		writeBannerText(&b, s)
	}
	b.WriteString("answers:\n")
	b.WriteString("PTR:\n")
	for _, ptr := range result.Answers.PTR {
		if ptr == "" {
			continue
		}
		fmt.Fprintf(&b, "%s\n", ptr)
	}
	return b.String()
}

func writeBannerText(b *strings.Builder, s Asset) {
	banner := s.Banner
	if len(banner) == 0 && len(s.TXT) > 0 {
		banner = parseBanner(s.TXT)
	}
	if len(banner) == 0 {
		return
	}

	keys := make([]string, 0, len(banner))
	for key := range banner {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	b.WriteString("Banner:\n")
	for _, key := range keys {
		if strings.TrimSpace(banner[key]) == "" {
			fmt.Fprintf(b, "%s\n", key)
			continue
		}
		fmt.Fprintf(b, "%s=%s\n", key, banner[key])
	}
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func serviceProtocol(serviceType string) string {
	serviceType = normalizeServiceType(serviceType)
	if strings.Contains(serviceType, "._udp") {
		return "udp"
	}
	return "tcp"
}
