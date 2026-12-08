// Copyright (c) Heeler contributors
// SPDX-License-Identifier: BSD-3-Clause

// Heeler's addition to libtailscale's package main, copied into the pinned
// libtailscale source tree by Scripts/build-native.sh.
//
// tsnet uploads its logs to log.tailscale.com. Setting TS_NO_LOGS_NO_SUPPORT
// from the host app with setenv(3) has no effect: the Go runtime copies the
// environment once at startup and os.Getenv never sees later C changes. And
// tsnet does not consult that knob before starting its logtail uploader
// anyway. These exports switch both off from inside the Go runtime.
//
// libtailscale also has no logout; heeler_tailscale_logout reaches tsnet's
// LocalAPI for it.

package main

// #include <errno.h>
// #include <stddef.h>
// #include <stdint.h>
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
	"unsafe"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/logtail"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
)

// heeler_tailscale_disable_log_upload opts the process out of log uploads:
// it sets TS_NO_LOGS_NO_SUPPORT through envknob (so tailscale.com code that
// asks envknob.NoLogsNoSupport sees it) and disables logtail, which stops
// every logtail.Logger, including tsnet's, from buffering or uploading.
// Call it before the first tailscale_new; it is idempotent.
//
//export heeler_tailscale_disable_log_upload
func heeler_tailscale_disable_log_upload() {
	envknob.SetNoLogsNoSupport()
	logtail.Disable()
}

// heeler_tailscale_logout signs the started server sd out: LocalAPI's
// logout tells the coordination server and drops the node key from the
// server's state, waiting at most timeoutMillis. A node that was never
// logged in returns 0 at once. On failure it returns -1 and records the
// reason for tailscale_errmsg; an unknown sd is EBADF.
//
//export heeler_tailscale_logout
func heeler_tailscale_logout(sd C.int, timeoutMillis C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return heelerRecErr(s, err)
	}
	timeout := time.Duration(timeoutMillis) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return heelerRecErr(s, lc.Logout(ctx))
}

var heelerServerMu sync.Mutex

func heelerRecErr(s *server, err error) C.int {
	heelerServerMu.Lock()
	defer heelerServerMu.Unlock()
	return s.recErr(err)
}

func heelerMarkStarted(s *server) {
	heelerServerMu.Lock()
	s.started = true
	heelerServerMu.Unlock()
}

//export heeler_tailscale_suspend
func heeler_tailscale_suspend(sd C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	lb := s.s.HeelerLocalBackend()
	if lb == nil {
		return 0
	}
	lb.SetSuspended(true)
	if mc := lb.MagicConn(); mc != nil {
		mc.SetNetworkUp(false)
	}
	return 0
}

//export heeler_tailscale_wake
func heeler_tailscale_wake(sd C.int, defaultIfname *C.char, networkChanged C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	netns.SetEnabled(true)
	if defaultIfname != nil {
		if name := C.GoString(defaultIfname); name != "" {
			netmon.UpdateLastKnownDefaultRouteInterface(name)
		}
	}
	lb := s.s.HeelerLocalBackend()
	if lb == nil {
		return 0
	}
	mc := lb.MagicConn()
	if mc != nil {
		if networkChanged != 0 {
			mc.RebindHard("ios-wake-netchange")
		} else {
			mc.RebindSoft()
		}
		mc.SetNetworkUp(true)
	}
	lb.SetSuspended(false)
	if networkChanged != 0 {
		if nm := s.s.HeelerNetMon(); nm != nil {
			nm.InjectEvent()
		}
	} else if mc != nil {
		go mc.ReSTUN("ios-wake")
	}
	return 0
}

func writeCState(out *C.char, length C.size_t, state string) {
	if out == nil || length == 0 {
		return
	}
	buf := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(length))
	n := copy(buf[:len(buf)-1], state)
	buf[n] = 0
}

//export heeler_tailscale_wait_ready
func heeler_tailscale_wait_ready(sd C.int, timeoutMillis C.uint32_t, stateOut *C.char, stateLen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		writeCState(stateOut, stateLen, "")
		return C.EBADF
	}
	if s.s.HeelerLocalBackend() == nil {
		if err := s.s.Start(); err != nil {
			writeCState(stateOut, stateLen, "")
			return heelerRecErr(s, err)
		}
		heelerMarkStarted(s)
	}
	lb := s.s.HeelerLocalBackend()
	if lb == nil {
		writeCState(stateOut, stateLen, "")
		return heelerRecErr(s, errors.New("tailscale backend not started"))
	}

	isReady := func(st ipn.State, browseURL string) bool {
		switch st {
		case ipn.Running:
			ip4, ip6 := s.s.TailscaleIPs()
			return (ip4.IsValid() || ip6.IsValid()) && lb.NetMapNoPeers() != nil
		case ipn.NeedsMachineAuth:
			return true
		case ipn.NeedsLogin:
			if browseURL != "" {
				return true
			}
			if status := lb.StatusWithoutPeers(); status != nil && status.AuthURL != "" {
				return true
			}
			return false
		default:
			return false
		}
	}

	if cur := lb.State(); isReady(cur, "") {
		writeCState(stateOut, stateLen, cur.String())
		return 0
	}

	timeout := time.Duration(timeoutMillis) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Millisecond
	}
	baseCtx := s.s.HeelerShutdownContext()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, timeout)
	defer cancel()

	var ready bool
	var finalState ipn.State
	lb.WatchNotifications(ctx, ipn.NotifyInitialState, nil, func(n *ipn.Notify) bool {
		var browseURL string
		if n.BrowseToURL != nil {
			browseURL = *n.BrowseToURL
		}
		cur := lb.State()
		if isReady(cur, browseURL) {
			ready = true
			finalState = cur
			return false
		}
		return true
	})

	if ready {
		writeCState(stateOut, stateLen, finalState.String())
		return 0
	}
	cur := lb.State()
	writeCState(stateOut, stateLen, cur.String())
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return C.ETIMEDOUT
	}
	if baseCtx.Err() != nil {
		return heelerRecErr(s, baseCtx.Err())
	}
	return heelerRecErr(s, errors.New("tailscale wait aborted"))
}

//export heeler_tailscale_status_json_ex
func heeler_tailscale_status_json_ex(sd C.int, includePeers C.int, jsonOut **C.char) C.int {
	if jsonOut == nil {
		panic("status_json_ex passed nil json_out")
	}
	*jsonOut = nil
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	lb := s.s.HeelerLocalBackend()
	if lb == nil {
		if err := s.s.Start(); err != nil {
			return heelerRecErr(s, err)
		}
		heelerMarkStarted(s)
		lb = s.s.HeelerLocalBackend()
	}
	if lb == nil {
		return heelerRecErr(s, errors.New("tailscale backend not started"))
	}
	var st *ipnstate.Status
	if includePeers != 0 {
		st = lb.Status()
	} else {
		st = lb.StatusWithoutPeers()
	}
	b, err := json.Marshal(st)
	if err != nil {
		return heelerRecErr(s, err)
	}
	*jsonOut = C.CString(string(b))
	return 0
}

//export heeler_tailscale_dial_timeout
func heeler_tailscale_dial_timeout(sd C.int, network, addr *C.char, timeoutMillis C.uint32_t, connOut *C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	netns.SetEnabled(true)
	timeout := time.Duration(timeoutMillis) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Millisecond
	}
	baseCtx := s.s.HeelerShutdownContext()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, timeout)
	defer cancel()

	netStr := C.GoString(network)
	addrStr := C.GoString(addr)
	var netConn net.Conn
	var err error
	if lb := s.s.HeelerLocalBackend(); lb != nil && lb.State() == ipn.Running {
		if d := s.s.HeelerDialer(); d != nil {
			netConn, err = d.UserDial(ctx, netStr, addrStr)
		} else {
			netConn, err = s.s.Dial(ctx, netStr, addrStr)
		}
	} else {
		netConn, err = s.s.Dial(ctx, netStr, addrStr)
	}
	if err != nil {
		heelerRecErr(s, err)
		if errors.Is(err, context.DeadlineExceeded) {
			return C.ETIMEDOUT
		}
		return -1
	}
	heelerMarkStarted(s)
	if err := newConn(s, netConn, connOut); err != nil {
		netConn.Close()
		return heelerRecErr(s, err)
	}
	return 0
}

// heeler_tailscale_log_upload_state reports what the Go side sees: bit 0 is
// set when envknob.NoLogsNoSupport() is true, bit 1 when logtail drops log
// lines instead of buffering them for upload. Both bits set (3) means log
// upload is off.
//
//export heeler_tailscale_log_upload_state
func heeler_tailscale_log_upload_state() C.int {
	var state C.int
	if envknob.NoLogsNoSupport() {
		state |= 1
	}
	if !logtailBuffersLines() {
		state |= 2
	}
	return state
}

// logtailBuffersLines writes one line through a throwaway logtail.Logger
// whose buffer only counts writes and whose HTTP client refuses every
// request, so the probe itself can never reach the network.
func logtailBuffersLines() bool {
	buffer := &countingBuffer{}
	logger := logtail.NewLogger(logtail.Config{
		Collection:   "heeler-probe.invalid",
		BaseURL:      "http://127.0.0.1:9",
		HTTPC:        &http.Client{Transport: refuseTransport{}},
		Stderr:       io.Discard,
		Buffer:       buffer,
		FlushDelayFn: func() time.Duration { return time.Hour },
	}, func(string, ...any) {})
	logger.Logf("heeler log upload probe")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	logger.Shutdown(ctx)
	return buffer.count() > 0
}

type countingBuffer struct {
	mu     sync.Mutex
	writes int
}

func (b *countingBuffer) TryReadLine() ([]byte, error) { return nil, nil }

func (b *countingBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	b.writes++
	b.mu.Unlock()
	return len(p), nil
}

func (b *countingBuffer) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.writes
}

type refuseTransport struct{}

func (refuseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("heeler log upload probe: network disabled")
}
