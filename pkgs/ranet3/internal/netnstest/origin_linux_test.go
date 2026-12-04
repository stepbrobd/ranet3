// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netnstest

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// under root a process in the initial network namespace fences, although its marker names a live ancestor of it that runs
// this executable in the namespace the marker names: a helper starts one there under a marker naming that helper
func TestMainFencesAProcessInTheInitialNetworkNamespace(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the fence holds under root alone")
	}
	if outsideInitialUser() {
		t.Skip("a process outside the initial user namespace may not enter the initial network namespace, which that one owns")
	}
	initial, err := initialNamespace()
	if err != nil {
		t.Fatal(err)
	}
	want := "fence helper: the run started in " + initial + "\n"
	observed := "fence helper: the tests run in "
	if out, code := runHelper(t, "starts a helper in the initial network namespace", false, nil); code != 0 || !strings.Contains(out, want) ||
		!strings.Contains(out, observed) || strings.Contains(out, observed+initial+"\n") {
		t.Errorf("the helper that starts a process in %s, the initial network namespace, exited %d, want 0 with %q and %s another namespace:\n%s", initial, code, want, observed, out)
	}
}

// under root a process whose marker names no ancestor of it fences, although the process the marker names runs this
// executable in the namespace the marker names: a helper made in a new network namespace under a marker naming its
// sibling, a helper that waits in this one
func TestMainFencesAProcessWhoseMarkerNamesNoAncestor(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the fence holds under root alone")
	}
	here := namespaceOf(t)
	waiter := helperCommand(t, "TestFenceHelper", "waits")
	if err := waiter.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = waiter.Wait() })
	helper := helperCommand(t, "TestFenceHelper", "says where its run started", fmt.Sprintf("%s=%s %d", originNamespace, here, waiter.Process.Pid))
	helper.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	raw, err := helper.CombinedOutput()
	out := string(raw)
	if err != nil || !strings.Contains(out, "netnstest: the tests run in ") || !strings.Contains(out, "fence helper: the run started in ") ||
		strings.Contains(out, "fence helper: the run started in "+here+"\n") {
		t.Errorf("the helper whose marker names its sibling in %s ended with %v, want 0 with its tests fenced and its run started in its own namespace:\n%s", here, err, out)
	}
}

func TestOriginNamespaceHelper(t *testing.T) {
	if os.Getenv(fenceHelper) != "says where its run started" {
		return
	}
	fmt.Printf("fence helper: the run started in %s\n", runOrigin)
	fmt.Printf("fence helper: the tests run in %s\n", namespaceOf(t))
}

// helperCommand makes a process of this binary that runs test as role, with the environment of this process
// but for this run's markers, and with env
func helperCommand(t *testing.T, test, role string, env ...string) *exec.Cmd {
	helper := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^"+test+"$", "-test.count=1", "-test.v")
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "RANET3_NETNS_") && !strings.HasPrefix(variable, fenceHelper+"=") {
			helper.Env = append(helper.Env, variable)
		}
	}
	helper.Env = append(append(helper.Env, env...), fenceHelper+"="+role)
	return helper
}

// startInInitialNamespace runs TestOriginNamespaceHelper in a process it starts in the initial network namespace, under a marker
// naming this process, an ancestor of that one that runs this executable in a namespace other than the initial one, and
// prints what that process printed
func startInInitialNamespace(t *testing.T) {
	helper := helperCommand(t, "TestOriginNamespaceHelper", "says where its run started", fmt.Sprintf("%s=%s %d", originNamespace, namespaceOf(t), os.Getpid()))
	var out []byte
	var err error
	onAnotherThread(func() {
		var initial *os.File
		if initial, err = os.Open("/proc/1/ns/net"); err != nil {
			return
		}
		defer initial.Close()
		if err = unix.Setns(int(initial.Fd()), unix.CLONE_NEWNET); err == nil {
			// a process starts in the namespaces of the thread that starts it
			out, err = helper.CombinedOutput()
		}
	})
	if err != nil {
		t.Fatalf("run a helper in the initial network namespace: %v\n%s", err, out)
	}
	fmt.Print(string(out))
}

// onAnotherThread runs f on a locked thread other than the first, the thread /proc names the namespaces of the process
// by, and ends that thread with f, so a namespace f enters goes with it
func onAnotherThread(f func()) {
	done := make(chan struct{})
	var run func()
	run = func() {
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			// hold the first thread, so the next goroutine runs on another
			go run()
			<-done
			runtime.UnlockOSThread()
			return
		}
		defer close(done)
		f()
	}
	go run()
	<-done
}
