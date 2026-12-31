//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
)

func loadStartupMembers() ([]tdtls.KeyEntry, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return nil, nil
	}
	path := filepath.Join(dir, "members.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read members credential: %w", err)
	}
	defer clear(raw)
	store, err := parseMembersFile(raw)
	if err != nil {
		return nil, errors.New("invalid members.json credential")
	}
	return store.toKeyEntries()
}

func startTLSCtrlSock(ctx context.Context, sockPath string, srv *tdtls.Server) (func(), error) {
	if sockPath == "" {
		return func() {}, nil
	}
	if !filepath.IsAbs(sockPath) {
		return nil, errors.New("--ctrl-sock must be an absolute path")
	}
	if st, err := os.Lstat(sockPath); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("--ctrl-sock exists and is not a Unix socket")
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, fmt.Errorf("remove stale ctrl-sock: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("stat ctrl-sock: %w", err)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen ctrl-sock: %w", err)
	}
	if err := os.Chmod(sockPath, 0600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod ctrl-sock: %w", err)
	}

	done := make(chan struct{})
	stopCtx, cancel := context.WithCancel(ctx)
	go func() {
		<-stopCtx.Done()
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				if stopCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			go handleTLSCtrlConn(conn, srv)
		}
	}()

	return func() {
		cancel()
		_ = ln.Close()
		_ = os.Remove(sockPath)
		<-done
	}, nil
}

func peerIsRoot(uc *net.UnixConn) bool {
	if uc == nil {
		return false
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var (
		cred *syscall.Ucred
		cerr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || cerr != nil || cred == nil {
		return false
	}
	return cred.Uid == 0
}

func handleTLSCtrlConn(conn net.Conn, srv *tdtls.Server) {
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok || !peerIsRoot(uc) {
		return
	}
	_ = uc.SetDeadline(time.Now().Add(ctrlTimeout))
	reqBytes, err := io.ReadAll(io.LimitReader(uc, ctrlMaxMsgBytes+1))
	defer clear(reqBytes)
	if err != nil || len(reqBytes) == 0 || len(reqBytes) > ctrlMaxMsgBytes {
		_, _ = uc.Write([]byte(`{"ok":false,"error":"invalid request size"}` + "\n"))
		return
	}
	respBytes := handleCtrlPayload(reqBytes, srv)
	_, _ = uc.Write(respBytes)
}

func ctrlClientCall(sockPath string, req ctrlRequest) (ctrlResponse, error) {
	st, err := os.Lstat(sockPath)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return ctrlResponse{}, errors.New("ctrl socket unavailable")
	}
	conn, err := net.DialTimeout("unix", sockPath, ctrlTimeout)
	if err != nil {
		return ctrlResponse{}, err
	}
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return ctrlResponse{}, errors.New("unexpected ctrl socket type")
	}
	_ = uc.SetDeadline(time.Now().Add(ctrlTimeout))
	payload, err := json.Marshal(req)
	if err != nil {
		return ctrlResponse{}, err
	}
	defer clear(payload)
	if len(payload) > ctrlMaxMsgBytes {
		return ctrlResponse{}, errors.New("ctrl request too large")
	}
	if _, err := uc.Write(payload); err != nil {
		return ctrlResponse{}, err
	}
	_ = uc.CloseWrite()

	respBytes, err := io.ReadAll(io.LimitReader(uc, ctrlMaxMsgBytes+1))
	if err != nil || len(respBytes) == 0 || len(respBytes) > ctrlMaxMsgBytes {
		return ctrlResponse{}, errors.New("invalid ctrl response")
	}
	var resp ctrlResponse
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return ctrlResponse{}, err
	}
	if !resp.OK {
		if resp.Error != "" {
			return resp, errors.New(resp.Error)
		}
		return resp, errors.New("ctrl request rejected")
	}
	return resp, nil
}

func ctrlReloadMembers(sockPath string, keys []ctrlKeyEntry) (int, error) {
	resp, err := ctrlClientCall(sockPath, ctrlRequest{
		Op:   "reload",
		Keys: keys,
	})
	if err != nil {
		return 0, err
	}
	return resp.DroppedConnections, nil
}

func ctrlFetchStats(sockPath string) ([]tdtls.MemberLiveStats, error) {
	resp, err := ctrlClientCall(sockPath, ctrlRequest{Op: "stats"})
	if err != nil {
		return nil, err
	}
	return resp.Stats, nil
}

func readMembersFile(expectedHash string) (membersFile, []byte, error) {
	raw, err := trustedFile(tlsMembersPath, 0600, maxMembersFileSize, expectedHash)
	if err != nil {
		return membersFile{}, nil, err
	}
	store, err := parseMembersFile(raw)
	if err != nil {
		clear(raw)
		return membersFile{}, nil, err
	}
	return store, raw, nil
}

func atomicWriteMembersBytes(raw []byte) error {
	if _, err := parseMembersFile(raw); err != nil {
		return err
	}
	tmp := filepath.Join(tlsConfigDir, ".next-"+newID())
	t := new(staged)
	defer t.rollback()
	if err := t.put(tmp, bytes.NewReader(raw), 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, tlsMembersPath); err != nil {
		return err
	}
	return syncDir(tlsConfigDir)
}

func saveMembersAndRegistry(oldReg tlsRegistry, oldRaw, newRaw []byte) (tlsRegistry, error) {
	if err := atomicWriteMembersBytes(newRaw); err != nil {
		return tlsRegistry{}, err
	}
	nextReg := oldReg
	nextReg.MembersHash = digest(newRaw)
	if err := saveTLSRegistry(nextReg); err != nil {
		_ = atomicWriteMembersBytes(oldRaw)
		return tlsRegistry{}, recovery
	}
	return nextReg, nil
}

func isTLSRunningNow(m tlsRegistry) bool {
	u, err := getTLSUnit()
	if err != nil {
		return false
	}
	_, ok := tlsRunning(u, m.Current, m.Port)
	return ok
}

func handleTLSMemberAction(cmd tlsMemberCmd, m tlsRegistry, certSHA256 string) error {
	if m.MembersHash == "" {
		return errors.New("UNSUPPORTED_SERVER_VERSION: upgrade xingzhou-tls to 0.7.0 before managing members")
	}
	switch cmd.Action {
	case "list-tls-members":
		store, raw, err := readMembersFile(m.MembersHash)
		if err != nil {
			return err
		}
		clear(raw)
		stats, serr := ctrlFetchStats(tlsCtrlSockPath)
		out := listMembersOutput{
			Schema:     tlsMembersSchema,
			Stamp:      m.stamp(),
			MaxMembers: tlsMaxMembers,
			LiveStats:  serr == nil,
			Members:    mergeMemberViews(store, stats),
		}
		return json.NewEncoder(os.Stdout).Encode(out)

	case "issue-tls-member":
		st, e := os.Stdout.Stat()
		if e != nil || st.Mode()&os.ModeCharDevice != 0 {
			return errors.New("PIPE_REQUIRED: client material cannot be printed to the terminal")
		}
		label, err := decodeMemberLabelB64(cmd.LabelB64)
		if err != nil {
			return err
		}
		store, oldRaw, err := readMembersFile(m.MembersHash)
		if err != nil {
			return err
		}
		defer clear(oldRaw)
		if store.activeCount() >= tlsMaxMembers {
			return errors.New("MAX_MEMBERS: maximum of 16 active members reached")
		}
		if len(store.Members) >= tlsMaxStoredMembers {
			return errors.New("MAX_STORED_MEMBERS: prune revoked members before issuing new ones")
		}
		rec, err := newMemberRecord(store, label, time.Now())
		if err != nil {
			return err
		}
		clientJSON, err := tdtls.BuildMemberClientJSONEx(m.Host, int(m.Port), m.SNI, certSHA256, m.RealityPublicKey, m.RealityShortID, rec.ID, rec.Label, rec.PSKHex)
		if err != nil {
			rec.PSKHex = ""
			rec.SubTokenHex = ""
			return err
		}
		defer clear(clientJSON)

		shareURI, err := tdtls.BuildShareURIEx(m.Host, int(m.Port), m.SNI, certSHA256, m.RealityPublicKey, m.RealityShortID, rec.PSKHex, rec.Label)
		if err != nil {
			rec.PSKHex = ""
			rec.SubTokenHex = ""
			return err
		}
		subURI, err := tdtls.BuildSubURIEx(m.Host, int(m.Port), m.SNI, certSHA256, m.RealityPublicKey, m.RealityShortID, rec.SubTokenHex, rec.Label)
		if err != nil {
			rec.PSKHex = ""
			rec.SubTokenHex = ""
			return err
		}

		store.Members = append(store.Members, rec)
		newRaw, err := encodeMembersFile(store)
		if err != nil {
			rec.PSKHex = ""
			rec.SubTokenHex = ""
			return err
		}
		defer clear(newRaw)

		nextReg, err := saveMembersAndRegistry(m, oldRaw, newRaw)
		if err != nil {
			rec.PSKHex = ""
			rec.SubTokenHex = ""
			return err
		}

		hotReloaded := false
		if isTLSRunningNow(nextReg) {
			keys := store.toCtrlKeys()
			if _, hrErr := ctrlReloadMembers(tlsCtrlSockPath, keys); hrErr == nil {
				hotReloaded = true
			} else {
				clearCtrlKeys(keys)
				if rErr := restartTLSAndCheck(nextReg.Current, nextReg.Port); rErr != nil {
					rec.PSKHex = ""
					rec.SubTokenHex = ""
					return rErr
				}
			}
			clearCtrlKeys(keys)
		}
		rec.PSKHex = ""
		rec.SubTokenHex = ""

		out := issueMemberOutput{
			Schema:      tlsMembersSchema,
			Stamp:       nextReg.stamp(),
			HotReloaded: hotReloaded,
			Member: memberPublicView{
				ID:              rec.ID,
				Label:           rec.Label,
				Status:          rec.Status,
				IsOwner:         false,
				HasSubscription: true,
				CreatedUTC:      rec.CreatedUTC,
				RevokedUTC:      "",
			},
			ClientJSON: string(clientJSON),
			ShareURI:   shareURI,
			SubURI:     subURI,
		}
		return json.NewEncoder(os.Stdout).Encode(out)

	case "rotate-tls-member-sub":
		st, e := os.Stdout.Stat()
		if e != nil || st.Mode()&os.ModeCharDevice != 0 {
			return errors.New("PIPE_REQUIRED: client material cannot be printed to the terminal")
		}
		store, oldRaw, err := readMembersFile(m.MembersHash)
		if err != nil {
			return err
		}
		defer clear(oldRaw)
		idx := -1
		for i := range store.Members {
			if store.Members[i].ID == cmd.MemberID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return errors.New("MEMBER_NOT_FOUND: member does not exist")
		}
		if store.Members[idx].Status != "active" {
			return errors.New("MEMBER_REVOKED: cannot rotate subscription for a revoked member")
		}
		newTok, err := newSubTokenHex()
		if err != nil {
			return err
		}
		subURI, err := tdtls.BuildSubURIEx(m.Host, int(m.Port), m.SNI, certSHA256, m.RealityPublicKey, m.RealityShortID, newTok, store.Members[idx].Label)
		if err != nil {
			newTok = ""
			return err
		}
		store.Members[idx].SubTokenHex = newTok
		newTok = ""

		newRaw, err := encodeMembersFile(store)
		if err != nil {
			store.Members[idx].SubTokenHex = ""
			return err
		}
		defer clear(newRaw)

		nextReg, err := saveMembersAndRegistry(m, oldRaw, newRaw)
		if err != nil {
			store.Members[idx].SubTokenHex = ""
			return err
		}

		hotReloaded := false
		if isTLSRunningNow(nextReg) {
			keys := store.toCtrlKeys()
			if _, hrErr := ctrlReloadMembers(tlsCtrlSockPath, keys); hrErr == nil {
				hotReloaded = true
			} else {
				clearCtrlKeys(keys)
				if rErr := restartTLSAndCheck(nextReg.Current, nextReg.Port); rErr != nil {
					store.Members[idx].SubTokenHex = ""
					return rErr
				}
			}
			clearCtrlKeys(keys)
		}
		view := memberPublicView{
			ID:              store.Members[idx].ID,
			Label:           store.Members[idx].Label,
			Status:          store.Members[idx].Status,
			IsOwner:         false,
			HasSubscription: true,
			CreatedUTC:      store.Members[idx].CreatedUTC,
			RevokedUTC:      store.Members[idx].RevokedUTC,
		}
		store.Members[idx].PSKHex = ""
		store.Members[idx].SubTokenHex = ""

		out := rotateMemberSubOutput{
			Schema:      tlsMembersSchema,
			Stamp:       nextReg.stamp(),
			HotReloaded: hotReloaded,
			Member:      view,
			SubURI:      subURI,
		}
		return json.NewEncoder(os.Stdout).Encode(out)

	case "revoke-tls-member":
		store, oldRaw, err := readMembersFile(m.MembersHash)
		if err != nil {
			return err
		}
		defer clear(oldRaw)
		idx := -1
		for i := range store.Members {
			if store.Members[i].ID == cmd.MemberID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return errors.New("MEMBER_NOT_FOUND: member does not exist")
		}
		if store.Members[idx].Status == "revoked" {
			return errors.New("MEMBER_REVOKED: member is already revoked")
		}
		store.Members[idx].PSKHex = ""
		store.Members[idx].SubTokenHex = ""
		store.Members[idx].Status = "revoked"
		store.Members[idx].RevokedUTC = time.Now().UTC().Format(time.RFC3339)

		newRaw, err := encodeMembersFile(store)
		if err != nil {
			return err
		}
		defer clear(newRaw)

		nextReg, err := saveMembersAndRegistry(m, oldRaw, newRaw)
		if err != nil {
			return err
		}

		hotReloaded := false
		dropped := 0
		if isTLSRunningNow(nextReg) {
			keys := store.toCtrlKeys()
			if d, hrErr := ctrlReloadMembers(tlsCtrlSockPath, keys); hrErr == nil {
				hotReloaded = true
				dropped = d
			} else {
				clearCtrlKeys(keys)
				if rErr := restartTLSAndCheck(nextReg.Current, nextReg.Port); rErr != nil {
					return rErr
				}
			}
			clearCtrlKeys(keys)
		}

		out := revokeMemberOutput{
			Schema:             tlsMembersSchema,
			Stamp:              nextReg.stamp(),
			MemberID:           cmd.MemberID,
			Status:             "revoked",
			HotReloaded:        hotReloaded,
			DroppedConnections: dropped,
		}
		return json.NewEncoder(os.Stdout).Encode(out)

	case "prune-tls-member":
		store, oldRaw, err := readMembersFile(m.MembersHash)
		if err != nil {
			return err
		}
		defer clear(oldRaw)
		idx := -1
		for i := range store.Members {
			if store.Members[i].ID == cmd.MemberID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return errors.New("MEMBER_NOT_FOUND: member does not exist")
		}
		if store.Members[idx].Status == "active" {
			return errors.New("MEMBER_ACTIVE: revoke the member before pruning")
		}
		store.Members = append(store.Members[:idx], store.Members[idx+1:]...)
		if store.Members == nil {
			store.Members = []memberRecord{}
		}
		newRaw, err := encodeMembersFile(store)
		if err != nil {
			return err
		}
		defer clear(newRaw)

		nextReg, err := saveMembersAndRegistry(m, oldRaw, newRaw)
		if err != nil {
			return err
		}
		out := pruneMemberOutput{
			Schema:   tlsMembersSchema,
			Stamp:    nextReg.stamp(),
			MemberID: cmd.MemberID,
			Pruned:   true,
		}
		return json.NewEncoder(os.Stdout).Encode(out)

	default:
		return usage
	}
}
