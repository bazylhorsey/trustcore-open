// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/bazylhorsey/trustcore-open/policy"
)

// The numbers of the file descriptors handed to the sandbox, after standard
// input, output and error.
const (
	fdConnect = 3 // where the program asks for connections; it keeps this one
	fdSpec    = 4 // the sandbox reads what to set up from here
	fdStatus  = 5 // and says here what went wrong
)

// spec tells the sandbox what to set up and what to run in it.
type spec struct {
	Command []string `json:"command"`
	Read    []string `json:"read"`
	Write   []string `json:"write"`
	Scratch string   `json:"scratch"`
	TryOut  bool     `json:"try_out"` // set everything up, run nothing
}

// tryOut checks the program and sets up its sandbox once without running it,
// so that a machine that cannot do it says so when the service starts.
func tryOut(ctx context.Context, c Config) error {
	info, err := os.Stat(c.Command[0])
	if err != nil {
		return err
	}
	st, _ := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0:
		return fmt.Errorf("%s is not a program", c.Command[0])
	case info.Mode().Perm()&0o022 != 0 || st == nil || st.Uid != 0 && int(st.Uid) != os.Geteuid():
		return fmt.Errorf("%s can be changed by another account; it must belong to root or to this service's account, and be writable by no one else", c.Command[0])
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err = start(ctx, c, policy.Send, nil, true)
	return err
}

func run(ctx context.Context, c Config, effect policy.Effect, input []byte) (outcome, error) {
	return start(ctx, c, effect, input, false)
}

// start runs the program once and returns when it and everything it started
// are gone.
func start(ctx context.Context, c Config, effect policy.Effect, input []byte, tryOut bool) (outcome, error) {
	// A place for temporary files. It is new for every call and removed after
	// it, so nothing can be left there for a later call to find.
	scratch, err := os.MkdirTemp("", "trustcore-connector-")
	if err != nil {
		return outcome{}, err
	}
	defer os.RemoveAll(scratch)
	what := spec{Command: c.Command, Read: c.Read, Scratch: scratch, TryOut: tryOut}
	if effect == policy.Read {
		what.Read = append(slices.Clone(c.Read), c.Write...)
	} else {
		what.Write = c.Write
	}
	text, err := json.Marshal(what)
	if err != nil {
		return outcome{}, err
	}

	ours, theirs, err := pair()
	if err != nil {
		return outcome{}, err
	}
	defer ours.Close()
	defer theirs.Close()
	specR, specW, err := os.Pipe()
	if err != nil {
		return outcome{}, err
	}
	defer specR.Close()
	defer specW.Close()
	statusR, statusW, err := os.Pipe()
	if err != nil {
		return outcome{}, err
	}
	defer statusR.Close()
	defer statusW.Close()

	// The kernel ends the program if the thread that started it goes away.
	// Keeping this goroutine on one thread makes that mean "if the broker does".
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cmd := &exec.Cmd{
		Path: "/proc/self/exe", Args: []string{helperName}, Dir: "/",
		Env: []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8",
			"HOME=" + scratch, "TMPDIR=" + scratch, fmt.Sprintf("TRUSTCORE_CONNECT_FD=%d", fdConnect)},
		Stdin:       bytes.NewReader(input),
		ExtraFiles:  []*os.File{theirs, specR, statusW},
		SysProcAttr: &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL},
	}
	// The program is the leader of its own process group, and the sandbox
	// keeps whatever it starts from leaving that group. So this ends all of it.
	var once sync.Once
	killAll := func() { once.Do(func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }) }
	stdout := &capped{max: MaxResult + 4096, full: killAll}
	stderr := &capped{max: 500}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Start(); err != nil {
		return outcome{}, fmt.Errorf("the connector's sandbox could not be started: %w", err)
	}
	theirs.Close()
	specR.Close()
	statusW.Close()
	go func() {
		specW.Write(text)
		specW.Close()
	}()
	stop := context.AfterFunc(ctx, killAll)
	defer stop()

	refused := make(chan int, 1)
	go func() { refused <- serveConnections(ctx, ours, c.reach(effect)) }()

	// Wait for the program to end without collecting it. Its number, and so
	// its group's, cannot be used again until it is collected, so the group
	// is certain to be the right one when what is left of it is ended.
	waitForExit(cmd.Process.Pid)
	killAll()
	werr := cmd.Wait()
	ours.Close()
	out := outcome{stdout: stdout.buf, stderr: stderr.buf, refused: <-refused}

	// Everything that could hold the other end is gone, so this cannot block.
	if problem, _ := io.ReadAll(io.LimitReader(statusR, 2000)); len(problem) > 0 {
		return outcome{}, fmt.Errorf("the connector's sandbox could not be set up, so it was not run: %s", problem)
	}
	if stdout.over {
		return outcome{}, errTooMuch
	}
	var exit *exec.ExitError
	if errors.As(werr, &exit) {
		out.exit = exit.ProcessState.String()
	}
	return out, nil
}

// capped keeps the first max bytes written to it and calls full if there are more.
type capped struct {
	buf  []byte
	max  int
	over bool
	full func()
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - len(c.buf); len(p) > room {
		c.buf = append(c.buf, p[:room]...)
		c.over = true
		if c.full != nil {
			c.full()
		}
		return len(p), nil
	}
	c.buf = append(c.buf, p...)
	return len(p), nil
}

// waitForExit returns when the process has ended, and leaves it to be collected.
func waitForExit(pid int) {
	const pPID, wExited, wNoWait = 1, 4, 0x01000000
	var info [128]byte
	for {
		_, _, errno := syscall.Syscall6(syscall.SYS_WAITID, pPID, uintptr(pid), uintptr(unsafe.Pointer(&info)), wExited|wNoWait, 0, 0)
		if errno != syscall.EINTR {
			return
		}
	}
}

// pair makes a connected pair of sockets that carry whole messages.
func pair() (*net.UnixConn, *os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	a, b := os.NewFile(uintptr(fds[0]), "connect"), os.NewFile(uintptr(fds[1]), "connect")
	defer a.Close()
	conn, err := net.FileConn(a)
	if err != nil {
		b.Close()
		return nil, nil, err
	}
	return conn.(*net.UnixConn), b, nil
}

// serveConnections answers a program that asks to be connected somewhere.
// One message holds one address. The answer is "ok" together with the
// connected socket, or the reason there is none. The broker makes the
// connection, so the program needs no right to make any.
func serveConnections(ctx context.Context, conn *net.UnixConn, allowed []string) (refused int) {
	buf := make([]byte, 1024)
	for asked := 1; ; asked++ {
		n, _, _, _, err := conn.ReadMsgUnix(buf, nil)
		if err != nil || n == 0 {
			return refused
		}
		answer := func(text string, fd *os.File) {
			var rights []byte
			if fd != nil {
				rights = syscall.UnixRights(int(fd.Fd())) // Fd also makes it an ordinary blocking socket
				defer fd.Close()
			}
			conn.WriteMsgUnix([]byte(text), rights, nil)
		}
		address := string(buf[:n])
		if !slices.Contains(allowed, address) {
			refused++
			answer("not allowed: this call may not connect to "+address, nil)
			continue
		}
		if asked > maxConnections {
			answer(fmt.Sprintf("not allowed: one call gets at most %d connections", maxConnections), nil)
			continue
		}
		d := net.Dialer{Timeout: 15 * time.Second}
		c, err := d.DialContext(ctx, "tcp", address)
		if err != nil {
			answer("could not connect: "+strings.TrimPrefix(err.Error(), "dial tcp "), nil)
			continue
		}
		file, err := c.(*net.TCPConn).File()
		c.Close()
		if err != nil {
			answer("could not connect: "+err.Error(), nil)
			continue
		}
		answer("ok", file)
	}
}
