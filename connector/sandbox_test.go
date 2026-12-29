// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package connector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/connector/client"
	"github.com/bazylhorsey/trustcore-open/policy"
)

// The test program is also the connector that the tests run. "probe" makes
// it try whatever a test asks and report what happened.
func TestMain(m *testing.M) {
	Reexec()
	if len(os.Args) == 2 && os.Args[1] == "probe" {
		client.Serve(func(_ string, args map[string]string) (string, error) { return probe(args["what"], args["at"]) })
		leave(0)
	}
	os.Exit(m.Run())
}

// leave ends the program at once. A program built with the race detector
// otherwise takes a second to end, which is as long as some connectors get.
func leave(code int) { syscall.RawSyscall(syscall.SYS_EXIT_GROUP, uintptr(code), 0, 0) }

func result(err error) (string, error) {
	if err != nil {
		return "", err
	}
	return "it worked", nil
}

func errno(e syscall.Errno) (string, error) {
	if e != 0 {
		return "", e
	}
	return "it worked", nil
}

func probe(what, at string) (string, error) {
	pid := os.Getppid()
	switch what {
	case "read":
		data, err := os.ReadFile(at)
		return string(data), err
	case "list":
		names, err := os.ReadDir(at)
		return fmt.Sprint(len(names)), err
	case "write":
		return result(os.WriteFile(at, []byte("changed"), 0o600))
	case "truncate":
		return result(os.Truncate(at, 0))
	case "remove":
		return result(os.Remove(at))
	case "chmod":
		return result(os.Chmod(at, 0o777))
	case "chtimes":
		return result(os.Chtimes(at, time.Unix(0, 0), time.Unix(0, 0)))
	case "link":
		return result(os.Link(at, "mine"))
	case "rename":
		return result(os.Rename(at, "mine"))
	case "symlink then read":
		if err := os.Symlink(at, "mine"); err != nil {
			return "", err
		}
		data, err := os.ReadFile("mine")
		return string(data), err
	case "shell":
		out, err := exec.Command("/bin/sh", "-c", at).CombinedOutput()
		if err != nil {
			err = fmt.Errorf("%w: %s", err, out)
		}
		return string(out), err
	case "scratch":
		if err := os.WriteFile("mine", []byte("kept"), 0o600); err != nil {
			return "", err
		}
		data, err := os.ReadFile("mine")
		dir, _ := os.Getwd()
		return string(data) + " " + dir, err
	case "environment":
		return strings.Join(os.Environ(), "\n"), nil
	case "open files":
		var open []string
		for fd := 0; fd < 256; fd++ {
			if _, _, e := syscall.RawSyscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); e == 0 {
				open = append(open, strconv.Itoa(fd))
			}
		}
		return strings.Join(open, " "), nil
	case "privileges":
		header := struct {
			version uint32
			pid     int32
		}{version: 0x20080522}
		var has [2]struct{ effective, permitted, inheritable uint32 }
		_, _, e := syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&has)), 0)
		if e != 0 {
			return "", e
		}
		return fmt.Sprint(has), nil

	case "socket":
		kinds := map[string][3]int{"tcp": {syscall.AF_INET, syscall.SOCK_STREAM, 0}, "udp": {syscall.AF_INET, syscall.SOCK_DGRAM, 0},
			"unix": {syscall.AF_UNIX, syscall.SOCK_STREAM, 0}, "netlink": {syscall.AF_NETLINK, syscall.SOCK_RAW, 0}}
		_, err := syscall.Socket(kinds[at][0], kinds[at][1], kinds[at][2])
		return result(err)
	case "socketpair":
		_, err := syscall.Socketpair(syscall.AF_UNIX, map[string]int{"stream": syscall.SOCK_STREAM, "datagram": syscall.SOCK_DGRAM}[at], 0)
		return result(err)
	case "fetch":
		hc := http.Client{Transport: &http.Transport{DialContext: func(_ context.Context, _, addr string) (net.Conn, error) { return client.Dial(addr) }}}
		res, err := hc.Get("http://" + at + "/")
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		return string(body), err
	case "redirect a connection":
		// Take a connection that was allowed and turn it into another one.
		conn, err := client.Dial(at)
		if err != nil {
			return "", fmt.Errorf("no connection to try it with: %w", err)
		}
		raw, _ := conn.(*net.TCPConn).SyscallConn()
		var e syscall.Errno
		raw.Control(func(fd uintptr) {
			nowhere := [16]byte{} // AF_UNSPEC: disconnect
			_, _, e = syscall.RawSyscall6(syscall.SYS_SENDTO, fd, 0, 0, 0x20000000, uintptr(unsafe.Pointer(&nowhere)), 16)
			if e == syscall.EPERM {
				_, _, e = syscall.RawSyscall(syscall.SYS_CONNECT, fd, uintptr(unsafe.Pointer(&nowhere)), 16)
			}
		})
		return errno(e)
	case "connect many":
		for i := 0; ; i++ {
			if _, err := client.Dial(at); err != nil {
				return fmt.Sprint(i), nil
			}
		}

	case "signal the broker":
		return result(syscall.Kill(pid, 0))
	case "trace the broker":
		return errno(func() syscall.Errno {
			_, _, e := syscall.RawSyscall6(syscall.SYS_PTRACE, syscall.PTRACE_ATTACH, uintptr(pid), 0, 0, 0, 0)
			return e
		}())
	case "read the broker's memory":
		_, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
		return result(err)
	case "limit the broker":
		var l syscall.Rlimit
		_, _, e := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, uintptr(pid), syscall.RLIMIT_NOFILE, 0, uintptr(unsafe.Pointer(&l)), 0, 0)
		return errno(e)
	case "leave the group":
		if _, err := syscall.Setsid(); !errors.Is(err, syscall.EPERM) {
			return "setsid", nil
		}
		return result(syscall.Setpgid(0, 0))
	case "leave a child behind":
		// Not waited for, and holding none of this program's output.
		cmd := exec.Command("/bin/sh", "-c", "trap '' HUP TERM INT; echo $$ > "+at+"/pid; while :; do sleep 0.05; echo alive >> "+at+"/beat; done")
		if err := cmd.Start(); err != nil {
			return "", err
		}
		for range 100 {
			if _, err := os.Stat(at + "/beat"); err == nil {
				return "started", nil
			}
			time.Sleep(20 * time.Millisecond)
		}
		return "", errors.New("the child never ran")
	case "new namespace":
		if err := syscall.Unshare(syscall.CLONE_NEWUSER); !errors.Is(err, syscall.EPERM) {
			return "unshare", nil
		}
		cmd := exec.Command("/bin/true")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER}
		return result(cmd.Run())
	case "call":
		nr, _ := strconv.ParseUint(at, 0, 64)
		_, _, e := syscall.RawSyscall6(uintptr(nr), 0, 0, 0, 0, 0, 0)
		return errno(e)

	case "sleep":
		time.Sleep(time.Hour)
	case "flood":
		for {
			os.Stdout.WriteString(strings.Repeat("x", 1<<16))
		}
	case "garbage":
		fmt.Println("this is not an answer")
		os.Stderr.WriteString("Kim's password is hunter2")
		leave(3)
	}
	return "", fmt.Errorf("the probe does not know %q", what)
}

// lab is a probe with somewhere to read, somewhere to write, a server that
// counts as inside, one that counts as outside, and things it was not given.
type lab struct {
	t               *testing.T
	c               *Connector
	dir             string
	inside, outside string
}

func newLab(t *testing.T, change func(*Config)) *lab {
	t.Helper()
	l := &lab{t: t, dir: t.TempDir()}
	for _, name := range []string{"settings", "data", "secret", "elsewhere"} {
		if err := os.Mkdir(filepath.Join(l.dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(l.dir, name, "file"), []byte("this is "+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	serve := func(name string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hello from "+name) }))
		t.Cleanup(s.Close)
		return s.Listener.Addr().String()
	}
	l.inside, l.outside = serve("inside"), serve("outside")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := []Arg{{Name: "what", About: "what to try", Payload: true}, {Name: "at", About: "on what", Payload: true, Optional: true}}
	cfg := Config{Name: "probe", Command: []string{self, "probe"}, Seconds: 20,
		Read: []string{filepath.Join(l.dir, "settings")}, Write: []string{filepath.Join(l.dir, "data")},
		Connect: []Destination{{Address: l.inside, Inside: true}, {Address: l.outside}},
		Verbs: []Verb{{Name: "reading", Effect: policy.Read, About: "a verb that reads", Args: args},
			{Name: "writing", Effect: policy.Write, About: "a verb that writes", Args: args},
			{Name: "sending", Effect: policy.Send, About: "a verb that sends", Args: args}}}
	if change != nil {
		change(&cfg)
	}
	cs, err := Open(context.Background(), []Config{cfg})
	if err != nil {
		if strings.Contains(err.Error(), "Landlock") {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	l.c = cs[0]
	return l
}

func (l *lab) try(verb, what, at string) (string, error) {
	args := map[string]any{"what": what}
	if at != "" {
		args["at"] = at
	}
	res, err := l.c.Execute(context.Background(), verb, args)
	if err != nil {
		return "", err
	}
	return res.Untrusted["text"].(string), nil
}

func (l *lab) works(verb, what, at, want string) string {
	l.t.Helper()
	got, err := l.try(verb, what, at)
	if err != nil || !strings.Contains(got, want) {
		l.t.Errorf("%s: %s %s: got %q, %v; want %q", verb, what, at, got, err, want)
	}
	return got
}

func (l *lab) fails(verb, what, at, why string) {
	l.t.Helper()
	got, err := l.try(verb, what, at)
	if err == nil || !strings.Contains(err.Error(), why) {
		l.t.Errorf("%s: %s %s: got %q, %v; want it refused with %q", verb, what, at, got, err, why)
	}
}

const denied, notPermitted = "permission denied", "operation not permitted"

func TestFiles(t *testing.T) {
	l := newLab(t, nil)
	at := func(name string) string { return filepath.Join(l.dir, name, "file") }
	verbs := []string{"reading", "writing", "sending"}
	for _, v := range verbs {
		l.works(v, "read", at("settings"), "this is settings")
		l.works(v, "read", at("data"), "this is data")
		l.works(v, "shell", "echo hello from $0", "hello from")
		l.fails(v, "read", at("secret"), denied)
		l.fails(v, "shell", "cat "+at("secret"), "Permission denied")
		l.fails(v, "list", l.dir, denied)
		l.fails(v, "read", "/etc/passwd", denied)
		l.fails(v, "list", "/proc", denied)
		l.fails(v, "write", at("settings"), denied)
		l.fails(v, "write", filepath.Join(l.dir, "elsewhere", "new"), denied)
		l.fails(v, "write", "/dev/shm/x", denied)
	}
	// Only a verb that changes something may change something.
	l.fails("reading", "write", at("data"), denied)
	l.fails("reading", "truncate", at("data"), denied)
	l.fails("reading", "remove", at("data"), denied)
	l.works("writing", "write", at("data"), "it worked")
	l.works("sending", "write", at("data"), "it worked")

	// The ways around that Landlock leaves open, and the usual tricks.
	for _, what := range []string{"chmod", "chtimes"} {
		l.fails("writing", what, at("secret"), notPermitted)
	}
	l.fails("writing", "symlink then read", at("secret"), "ermission denied")
	for _, what := range []string{"link", "rename"} {
		if got, err := l.try("writing", what, at("secret")); err == nil {
			t.Errorf("%s: %s", what, got)
		}
	}
	if data, err := os.ReadFile(at("secret")); err != nil || string(data) != "this is secret" {
		t.Fatalf("%q %v", data, err)
	}
	if info, err := os.Stat(at("secret")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info.Mode(), err)
	}

	// Temporary files work, and are gone afterwards.
	_, dir, _ := strings.Cut(l.works("reading", "scratch", "", "kept "), " ")
	if _, err := os.Stat(dir); dir == "" || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary files were left in %q: %v", dir, err)
	}
}

func TestConnections(t *testing.T) {
	l := newLab(t, nil)
	for _, v := range []string{"reading", "writing", "sending"} {
		l.works(v, "fetch", l.inside, "hello from inside")
		for _, kind := range []string{"tcp", "udp", "unix", "netlink"} {
			l.fails(v, "socket", kind, notPermitted)
		}
		l.fails(v, "socketpair", "datagram", notPermitted)
		l.works(v, "socketpair", "stream", "it worked")
		l.fails(v, "fetch", "127.0.0.1:1", "not allowed")
		l.fails(v, "redirect a connection", l.inside, notPermitted)
	}
	// Only a verb that sends, which waits for a person, reaches outside.
	l.works("sending", "fetch", l.outside, "hello from outside")
	l.fails("reading", "fetch", l.outside, "not allowed")
	l.fails("writing", "fetch", l.outside, "not allowed")
	l.works("reading", "connect many", l.inside, fmt.Sprint(maxConnections))

	// A connector that asks for what it may not have is noted in the log.
	res, err := l.c.Execute(context.Background(), "reading", map[string]any{"what": "connect many", "at": l.outside})
	if err != nil || !strings.Contains(res.Summary, "was refused: 1") {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestOtherProcessesAndTheKernel(t *testing.T) {
	t.Setenv("SECRET_OF_THE_BROKER", "hunter2")
	l := newLab(t, nil)
	v := "sending" // the verb that is allowed the most
	if env := l.works(v, "environment", "", "TMPDIR="); strings.Contains(env, "hunter2") {
		t.Errorf("the broker's environment was passed on:\n%s", env)
	}
	if got := l.works(v, "open files", "", "0 1 2 3"); got != "0 1 2 3" {
		t.Errorf("open files: %s", got)
	}
	l.works(v, "privileges", "", "[{0 0 0} {0 0 0}]")
	l.fails(v, "trace the broker", "", notPermitted)
	l.fails(v, "read the broker's memory", "", denied)
	l.fails(v, "limit the broker", "", notPermitted)
	l.fails(v, "leave the group", "", notPermitted)
	l.fails(v, "new namespace", "", notPermitted)
	for _, name := range closed {
		if nr, ok := sysnum[name]; ok {
			l.fails(v, "call", fmt.Sprint(nr), notPermitted)
		}
	}
	for _, nr := range []string{fmt.Sprint(newest + 1), "0x40000027", fmt.Sprint(sysnum["clone3"])} {
		l.fails(v, "call", nr, "not implemented")
	}
	if abi, _, _ := syscall.Syscall(sysLandlockCreate, 0, 0, 1); abi >= 6 {
		l.fails(v, "signal the broker", "", notPermitted)
	}
}

func TestNothingOutlivesItsCall(t *testing.T) {
	l := newLab(t, nil)
	data := filepath.Join(l.dir, "data")
	l.works("writing", "leave a child behind", data, "started")
	before, err := os.ReadFile(filepath.Join(data, "beat"))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if after, _ := os.ReadFile(filepath.Join(data, "beat")); len(after) != len(before) {
		t.Fatal("a process the connector started was still running after the call")
	}
}

func TestAConnectorThatMisbehaves(t *testing.T) {
	l := newLab(t, func(c *Config) { c.Seconds = 1 })
	start := time.Now()
	l.fails("sending", "sleep", "", "did not finish within 1 seconds and was stopped; whether it had done anything by then is not known")
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("stopping it took %s", took)
	}
	l = newLab(t, nil)
	l.fails("reading", "flood", "", "returned more than")

	// What it says when it fails is content, and is marked as such.
	_, err := l.try("reading", "garbage", "")
	var content broker.ContentError
	if !errors.As(err, &content) || !strings.Contains(err.Error(), "exit status 3") || !strings.Contains(err.Error(), "hunter2") {
		t.Errorf("%T %v", err, err)
	}
	if _, err = l.try("reading", "read", "/etc/shadow"); !errors.As(err, &content) {
		t.Errorf("%T %v", err, err)
	}
}

func TestOpenRefusesWhatItCannotHold(t *testing.T) {
	l := newLab(t, nil)
	good := l.c.Config()
	program := filepath.Join(l.dir, "elsewhere", "program")
	if err := os.WriteFile(program, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	try := func(want string, change func(*Config)) {
		t.Helper()
		c := good
		change(&c)
		if _, err := Open(context.Background(), []Config{c}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}
	try("no such file", func(c *Config) { c.Command = []string{"/usr/bin/there-is-no-such-program"} })
	try("no such file", func(c *Config) { c.Read = []string{"/etc/there-is-no-such-file"} })
	try("is not a program", func(c *Config) { c.Command = []string{filepath.Join(l.dir, "secret", "file")} })
	if err := os.Chmod(program, 0o722); err != nil {
		t.Fatal(err)
	}
	try("can be changed by another account", func(c *Config) { c.Command = []string{program} })
	if _, err := Open(context.Background(), []Config{good, good}); err == nil {
		t.Error("two connectors with one name")
	}
}
