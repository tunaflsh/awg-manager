package awg

import (
	"bufio"
	"bytes"
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

// PeerRuntime contains live telemetry parsed from `awg show <iface> dump`.
type PeerRuntime struct {
	PublicKey           string    `json:"public_key"`
	Endpoint            string    `json:"endpoint,omitempty"`
	AllowedIPs          string    `json:"allowed_ips,omitempty"`
	LatestHandshake     time.Time `json:"latest_handshake,omitempty"`
	RxBytes             uint64    `json:"rx_bytes"`
	TxBytes             uint64    `json:"tx_bytes"`
	PersistentKeepalive int       `json:"persistent_keepalive,omitempty"`
}

// QueryRuntime fetches live peer stats for iface using a single `awg show <iface> dump` invocation.
// If the interface is down or `awg` returns an error, active is false and an empty map is returned.
func QueryRuntime(ctx context.Context, runner sysutil.Runner, iface string) (map[string]PeerRuntime, bool, error) {
	out, err := runner.Output(ctx, "awg", "show", iface, "dump")
	if err != nil {
		return map[string]PeerRuntime{}, false, err
	}
	return ParseDump(out), true, nil
}

// ParseDump parses tab-separated output from `awg show <iface> dump`.
func ParseDump(raw []byte) map[string]PeerRuntime {
	peers := make(map[string]PeerRuntime)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if first {
			// Line 1 is the interface header (private-key, public-key, listen-port, fwmark, ...).
			first = false
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 8 {
			continue
		}
		pr := PeerRuntime{
			PublicKey:  fields[0],
			AllowedIPs: fields[3],
		}
		if fields[2] != "(none)" {
			pr.Endpoint = fields[2]
		}
		if epoch, err := strconv.ParseInt(fields[4], 10, 64); err == nil && epoch > 0 {
			pr.LatestHandshake = time.Unix(epoch, 0).UTC()
		}
		if rx, err := strconv.ParseUint(fields[5], 10, 64); err == nil {
			pr.RxBytes = rx
		}
		if tx, err := strconv.ParseUint(fields[6], 10, 64); err == nil {
			pr.TxBytes = tx
		}
		if ka, err := strconv.Atoi(fields[7]); err == nil && ka > 0 {
			pr.PersistentKeepalive = ka
		}
		peers[pr.PublicKey] = pr
	}
	return peers
}
