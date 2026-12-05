package service

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

var (
	relayDNSLabel    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	numericAddress   = regexp.MustCompile(`(?i)^([0-9]+|0x[0-9a-f]+)(\.([0-9]+|0x[0-9a-f]+))*$`)
	zeroNetPrefix    = netip.MustParsePrefix("0.0.0.0/8")
	nat64Prefix      = netip.MustParsePrefix("64:ff9b::/96")
	alibabaIMDSAddr  = netip.MustParseAddr("100.100.100.200")
	awsIPv6IMDSAddr  = netip.MustParseAddr("fd00:ec2::254")
	ipv4Broadcast    = netip.MustParseAddr("255.255.255.255")
	relayCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")
)

func normalizeTargetHost(raw, field string, blockPrivate bool) (string, error) {
	invalid := errors.New(field + " must be an IP address or DNS hostname")
	host := strings.TrimSpace(raw)
	if host == "" || len(host) > 253 || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "", invalid
	}
	literal := host
	bracketed := strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]")
	if bracketed {
		literal = host[1 : len(host)-1]
	}
	if ip, err := netip.ParseAddr(literal); err == nil {
		if ip.Zone() != "" || (bracketed && !ip.Is6()) {
			return "", invalid
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsMulticast() || ip == ipv4Broadcast || ip == alibabaIMDSAddr || ip == awsIPv6IMDSAddr ||
			(ip.Is4() && zeroNetPrefix.Contains(ip)) || (ip.Is6() && nat64Prefix.Contains(ip)) {
			return "", errors.New(field + " cannot be a loopback, unspecified, link-local, multicast or metadata address")
		}
		if blockPrivate && (ip.IsPrivate() || (ip.Is4() && relayCGNATPrefix.Contains(ip))) {
			return "", errors.New(field + " cannot be a private or CGNAT address")
		}
		return ip.String(), nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "localhost" || strings.HasSuffix(name, ".localhost") ||
		name == "metadata.google.internal" || name == "metadata.goog" || name == "instance-data" || name == "metadata" {
		return "", errors.New(field + " cannot be a localhost or metadata name")
	}
	// Resolvers may interpret legacy numeric hostnames as IPv4 addresses.
	if numericAddress.MatchString(name) {
		return "", invalid
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if !relayDNSLabel.MatchString(label) {
			return "", invalid
		}
	}
	return host, nil
}

// NormalizeRelayTargetHost validates the literal destination supplied by an administrator.
func NormalizeRelayTargetHost(raw string) (string, error) {
	return normalizeTargetHost(raw, "relay_target_host", false)
}

// NormalizeRealityHandshakeServer validates a VLESS Reality fallback decoy destination.
func NormalizeRealityHandshakeServer(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	return normalizeTargetHost(raw, "reality_handshake_server", true)
}
