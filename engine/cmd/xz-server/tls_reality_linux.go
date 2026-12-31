//go:build linux

package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
)

// enableRealityTLS migrates a running legacy Pin-TLS deployment in place to XTLS
// REALITY. The deployment ID, port, WAN device, owner PSK and all members are
// preserved. A fresh owner tls-nodes.json is staged for zero-plaintext claim.
// Any activation failure restores the previous unit, registry and files.
func enableRealityTLS(m tlsRegistry, sni string) error {
	if m.Pending != nil {
		return recovery
	}
	if m.isReality() {
		return errors.New("REALITY_ALREADY_ENABLED: this server already runs REALITY")
	}
	if m.ClientHash != "" {
		return errors.New("CLAIM_PENDING: claim the pending node before enabling REALITY")
	}
	if !versionAtLeast(m.Current.Version, "0.9.7") {
		return errors.New("UNSUPPORTED_SERVER_VERSION: upgrade xingzhou-tls to 0.9.7 before enabling REALITY")
	}
	if m.MembersHash == "" || !m.isV2UnitHash(m.UnitHash) {
		return errors.New("UNSUPPORTED_SERVER_VERSION: upgrade xingzhou-tls to 0.9.7 before enabling REALITY")
	}
	if !tlsBootOwned() {
		return unsafeState
	}
	sni = realitySNIOrDefault(sni)

	pskRaw, err := trustedFile(tlsPSKPath, 0600, 256, m.PSKHash)
	if err != nil {
		return unsafeState
	}
	ownerPSK := strings.TrimSpace(string(pskRaw))
	clear(pskRaw)

	gen, err := tdtls.GenerateRealityConfig(tdtls.GenRealityConfigParams{
		SNI:            sni,
		Dest:           net.JoinHostPort(sni, "443"),
		Server:         m.Host,
		Port:           int(m.Port),
		NodeID:         "node-01",
		Label:          "Xingzhou Node 01 (TD-TLS-1)",
		ExistingPSKHex: ownerPSK,
	})
	ownerPSK = ""
	if err != nil {
		return err
	}
	defer clear(gen.RealityJSON)
	defer clear(gen.ClientJSON)

	old := m
	next := m
	next.SNI = sni
	next.RealityHash = digest(gen.RealityJSON)
	next.RealityPublicKey = gen.PublicKeyB64
	next.RealityShortID = gen.ShortID
	next.ClientHash = digest(gen.ClientJSON)
	v3Hash := digest([]byte(renderTLSUnitV3(m.Port, m.WanDev)))
	next.UnitHash = v3Hash
	if regBytes, e := encode(next); e != nil {
		return e
	} else if _, e = parseTLSRegistry(regBytes); e != nil {
		return e
	}

	tx := new(staged)
	if tx.put(tlsRealityPath, bytes.NewReader(gen.RealityJSON), 0600) != nil ||
		tx.put(tlsClientPath, bytes.NewReader(gen.ClientJSON), 0600) != nil ||
		syncDir(tlsConfigDir) != nil {
		tx.rollback()
		return errors.New("STAGING: could not write REALITY credentials")
	}

	restore := func() error {
		if saveTLSRegistry(old) != nil {
			return recovery
		}
		_ = os.Remove(tlsRealityPath)
		_ = os.Remove(tlsClientPath)
		if syncDir(tlsConfigDir) != nil {
			return recovery
		}
		if writeTLSUnitFile(old, old.UnitHash) != nil {
			return recovery
		}
		if restartTLSAndCheck(old.Current, old.Port) != nil {
			return recovery
		}
		if _, _, e := readTLSDeployment(); e != nil {
			return recovery
		}
		return errors.New("ENABLE_REALITY_ROLLED_BACK: REALITY activation failed; previous Pin-TLS service restored")
	}

	if saveTLSRegistry(next) != nil {
		tx.rollback()
		_ = saveTLSRegistry(old)
		return recovery
	}
	if writeTLSUnitFile(next, v3Hash) != nil {
		return restore()
	}
	if restartTLSAndCheck(next.Current, next.Port) != nil {
		return restore()
	}
	if _, _, e := readTLSDeployment(); e != nil {
		return restore()
	}
	_ = syncDir(filepath.Dir(tlsUnitPath))
	return nil
}
