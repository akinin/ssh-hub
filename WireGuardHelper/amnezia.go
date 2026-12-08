package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

var amneziaFields = map[string]string{
	"Jc": "jc", "Jmin": "jmin", "Jmax": "jmax",
	"S1": "s1", "S2": "s2", "S3": "s3", "S4": "s4",
	"H1": "h1", "H2": "h2", "H3": "h3", "H4": "h4",
	"I1": "i1", "I2": "i2", "I3": "i3", "I4": "i4", "I5": "i5",
	"HeaderProtectionKey": "header_protection_key", "ContentPaddingAddition": "content_padding_addition",
	"RekeyAfterTime": "rekey_after_time", "RekeyTimeout": "rekey_timeout", "RejectAfterTime": "reject_after_time",
	"KeepaliveTimeout": "keepalive_timeout", "MaxHandshakeAttempts": "max_handshake_attempts",
	"RandomTrailers": "random_trailers", "DisableCookies": "disable_cookies",
}

var amneziaSignatureLength = regexp.MustCompile(`<(?:r|rc|rd|dz)\s+([^\s>]+)`)

func boundedAWGRange(value string, maximum uint32) bool {
	var interval device.UintRange
	return interval.FromString(value) == nil && uint32(uint64(interval)>>32) <= maximum
}

func amneziaOption(field, value string) (string, error) {
	option, known := amneziaFields[field]
	if !known {
		return "", errors.New("unsupported_field")
	}
	if strings.ContainsRune(value, 0) || len(value) > 4096 {
		return "", errors.New("invalid_amnezia_field")
	}
	var valid bool
	switch field {
	case "HeaderProtectionKey":
		converted, err := key(value)
		if err != nil {
			return "", errors.New("invalid_amnezia_key")
		}
		value = converted
		valid = true
	case "RandomTrailers", "DisableCookies":
		flag, err := strconv.ParseBool(value)
		valid, value = err == nil, strconv.FormatBool(flag)
	case "Jc":
		n, err := strconv.ParseUint(value, 10, 8)
		valid = err == nil && n <= 128
	case "Jmin", "Jmax", "S1", "S2", "S3", "S4":
		n, err := strconv.ParseUint(value, 10, 16)
		valid = err == nil && n <= 60000
	case "H1", "H2", "H3", "H4":
		valid = boundedAWGRange(value, ^uint32(0)-1)
	case "ContentPaddingAddition":
		valid = boundedAWGRange(value, 60000)
	case "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout":
		valid = boundedAWGRange(value, 86400)
	case "MaxHandshakeAttempts":
		valid = boundedAWGRange(value, 1000)
	default:
		size := len(value)
		for _, match := range amneziaSignatureLength.FindAllStringSubmatch(value, -1) {
			n, err := strconv.ParseUint(match[1], 10, 16)
			if err != nil || n > 60000 {
				return "", errors.New("invalid_amnezia_signature")
			}
			size += int(n)
		}
		valid = size <= 60000
	}
	if !valid {
		return "", errors.New("invalid_amnezia_field")
	}
	return fmt.Sprintf("%s=%s\n", option, value), nil
}

// Hide the netstack's initial EventUp to validate configuration without opening
// a UDP listener. Endpoints are checked syntactically by parse and resolved at start.
type offlineTun struct{ tun.Device }

func (offlineTun) Events() <-chan tun.Event {
	events := make(chan tun.Event)
	close(events)
	return events
}

func validateAmnezia(c configuration) error {
	tunnel, _, err := netstack.CreateNetTUN(c.Addresses, c.DNS, c.MTU)
	if err != nil {
		return errors.New("network_failed")
	}
	dev := device.NewDevice(offlineTun{tunnel}, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	var settings strings.Builder
	for _, line := range strings.Split(c.IPC, "\n") {
		if line != "" && !strings.HasPrefix(line, "endpoint=") && !strings.HasPrefix(line, "listen_port=") {
			settings.WriteString(line + "\n")
		}
	}
	if err := dev.IpcSet(settings.String()); err != nil {
		return errors.New("invalid_amnezia_configuration")
	}
	return nil
}
