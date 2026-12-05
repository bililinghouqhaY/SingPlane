package service

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"singplane/server/internal/db"
)

var SecurityPolicyDefaults = map[string]string{
	"sec_block_private_egress":        "true",
	"sec_block_smtp_egress":           "true",
	"sec_block_bt_egress":             "true",
	"sec_track_active_ips":            "true",
	"active_ip_window_minutes":        "10",
	"active_ip_limit":                 "4",
	"token_bruteforce_window_minutes": "10",
	"token_bruteforce_threshold":      "25",
	"auto_ban_minutes":                "30",
	"hourly_traffic_spike_gb":         "30",
}

var securityPolicyRanges = map[string][2]int{
	"active_ip_window_minutes":        {1, 120},
	"active_ip_limit":                 {2, 50},
	"token_bruteforce_window_minutes": {1, 120},
	"token_bruteforce_threshold":      {3, 200},
	"auto_ban_minutes":                {5, 1440},
	"hourly_traffic_spike_gb":         {0, 10000},
}

type NodeSecurityPolicy struct {
	BlockBTEgress      bool `json:"block_bt_egress"`
	BlockPrivateEgress bool `json:"block_private_egress"`
	BlockSMTPEgress    bool `json:"block_smtp_egress"`
	TrackActiveIPs     bool `json:"track_active_ips"`
}

type FullSecurityPolicy struct {
	NodeSecurityPolicy
	ActiveIPWindowMinutes        int
	ActiveIPLimit                int
	TokenBruteforceWindowMinutes int
	TokenBruteforceThreshold     int
	AutoBanMinutes               int
	HourlyTrafficSpikeGB         int
}

func ValidateSecurityPolicySetting(key, value string) error {
	if _, ok := SecurityPolicyDefaults[key]; !ok {
		return fmt.Errorf("unknown security policy setting: %s", key)
	}
	if bounds, ok := securityPolicyRanges[key]; ok {
		n, err := strconv.Atoi(value)
		if err != nil || strconv.Itoa(n) != value || n < bounds[0] || n > bounds[1] {
			return fmt.Errorf("%s must be an integer between %d and %d", key, bounds[0], bounds[1])
		}
	} else if value != "true" && value != "false" {
		return fmt.Errorf("%s must be true or false", key)
	}
	return nil
}

// Keep a threshold within the per-source evidence budget for its window.
const securityEventsPerSourceMinute = 120

func ValidateStrikeWindow(window, threshold int) error {
	if threshold > window*securityEventsPerSourceMinute {
		return fmt.Errorf("token_bruteforce_threshold exceeds %d events for the configured window", window*securityEventsPerSourceMinute)
	}
	return nil
}

func CurrentSecurityPolicy(ctx context.Context, q db.Querier) (FullSecurityPolicy, error) {
	keys := make([]any, 0, len(SecurityPolicyDefaults))
	values := make(map[string]string, len(SecurityPolicyDefaults))
	for key, def := range SecurityPolicyDefaults {
		keys = append(keys, key)
		values[key] = def
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")
	rows, err := q.QueryContext(ctx, "SELECT key,value FROM system_settings WHERE key IN ("+marks+")", keys...)
	if err != nil {
		return FullSecurityPolicy{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return FullSecurityPolicy{}, err
		}
		values[key] = value
	}
	if err := rows.Err(); err != nil {
		return FullSecurityPolicy{}, err
	}

	number := func(key string) int {
		n, err := strconv.Atoi(values[key])
		if err != nil || strconv.Itoa(n) != values[key] {
			n, _ = strconv.Atoi(SecurityPolicyDefaults[key])
		}
		bounds := securityPolicyRanges[key]
		return min(max(n, bounds[0]), bounds[1])
	}
	window, threshold := number("token_bruteforce_window_minutes"), number("token_bruteforce_threshold")
	// Older settings were validated independently. Enforce a reachable threshold
	// without interrupting config generation for existing installations.
	if ValidateStrikeWindow(window, threshold) != nil {
		threshold = window * securityEventsPerSourceMinute
	}
	return FullSecurityPolicy{
		// Only an explicit false disables a node protection.
		NodeSecurityPolicy: NodeSecurityPolicy{
			BlockPrivateEgress: values["sec_block_private_egress"] != "false",
			BlockSMTPEgress:    values["sec_block_smtp_egress"] != "false",
			BlockBTEgress:      values["sec_block_bt_egress"] != "false",
			TrackActiveIPs:     values["sec_track_active_ips"] != "false",
		},
		ActiveIPWindowMinutes:        number("active_ip_window_minutes"),
		ActiveIPLimit:                number("active_ip_limit"),
		TokenBruteforceWindowMinutes: window,
		TokenBruteforceThreshold:     threshold,
		AutoBanMinutes:               number("auto_ban_minutes"),
		HourlyTrafficSpikeGB:         number("hourly_traffic_spike_gb"),
	}, nil
}
