// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/statefile"
)

// This file is down and up, the verbs that take the node off the mesh and put it back.
// down is the one verb whose state outlives the process, as a flag in the state directory holding when the node went down
// down writes the flag before it acts and up retains it until sourced admission succeeds
// a crash during admission restarts down, rather than treating a refused up as durable
// the sweep is the shutdown's own leave, so taking a node down and stopping it cannot tear it down two ways

var errNoStateDir = errors.New("control: this daemon keeps no state directory, so a down could not outlive it")

// SetStateDir names the directory the down flag lives in and reads the flag, making the directory where it is missing
// a node whose flag is there comes up down, its tun, socket and metrics open and nothing else of the mesh started
// it then starts the speaker from the Babel state kept beside the flag, see startBabel
// it runs before Run and before the socket serves a verb
// the move it records for a flag therefore comes before any verb's
func (c *Client) SetStateDir(dir string) error {
	if err := os.MkdirAll(dir, stateDirMode); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	since, down, err := readDownFlag(dir)
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	c.stateDir = dir
	if down {
		c.downSince.Store(&since)
		c.noteMove(true, control.CauseFlag, since, 0)
		slog.Info(fmt.Sprintf("this node is down since %s, as %s says, and ranet3 up puts it back on the mesh", stamp(since), filepath.Join(dir, downFlag)))
	}
	c.startBabel(dir)
	return nil
}

// Down takes the node off the mesh until Up puts it back, through every restart and reboot between
func (c *Client) Down(ctx context.Context) (result control.Result, err error) {
	defer func() { c.noteVerb(ctx, "down", "", result, err) }()
	if c.stateDir == "" {
		return control.Result{}, errNoStateDir
	}
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	if since := c.downSince.Load(); since != nil {
		_, flagErr := os.Stat(filepath.Join(c.stateDir, downFlag))
		switch {
		case errors.Is(flagErr, fs.ErrNotExist):
			if err := writeDownFlag(c.stateDir, *since); err != nil {
				return control.Result{}, fmt.Errorf("control: the down flag could not be restored, so down intent may not survive a restart: %w", err)
			}
			c.syncStateDir()
		case flagErr != nil:
			return control.Result{}, fmt.Errorf("control: the down flag could not be checked: %w", flagErr)
		}
		return control.Result{Detail: "This node was already down, since " + stamp(*since)}, nil
	}
	since := time.Now().UTC()
	if err := writeDownFlag(c.stateDir, since); err != nil {
		return control.Result{}, fmt.Errorf("control: the down flag could not be written, so this node stays on the mesh: %w", err)
	}
	c.syncStateDir()
	c.downSince.Store(&since)
	c.runningMu.Lock()
	applyErr := c.applyInstalledLocked()
	c.runningMu.Unlock()
	closed := c.leave()
	c.noteMove(true, control.CauseRequest, since, len(closed))
	if applyErr != nil {
		return control.Result{}, fmt.Errorf("control: this node is down but its reconciler did not finish stopping: %w", applyErr)
	}
	slog.Info(fmt.Sprintf("control: this node is down, %d session(s) closed", len(closed)))
	return control.Result{Acted: closed,
		Detail: fmt.Sprintf("This node is off the mesh with %d session(s) closed, and it stays off through a restart until ranet3 up", len(closed))}, nil
}

// Up removes the flag after sourced admission and puts the node back on the mesh, a subsystem somebody disabled staying disabled.
// The node starts dialing only after that admission succeeds and the flag is gone.
func (c *Client) Up(ctx context.Context) (result control.Result, err error) {
	defer func() { c.noteVerb(ctx, "up", "", control.Result{}, err) }()
	if c.stateDir == "" {
		return control.Result{}, errNoStateDir
	}
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	if err := c.refuseWhileStopping("go up"); err != nil {
		return control.Result{}, err
	}
	since := c.downSince.Load()
	if since == nil {
		return control.Result{Detail: "This node was already up"}, nil
	}
	flag := filepath.Join(c.stateDir, downFlag)
	if _, statErr := os.Stat(flag); errors.Is(statErr, fs.ErrNotExist) {
		if err := writeDownFlag(c.stateDir, *since); err != nil {
			return control.Result{}, fmt.Errorf("control: the down flag could not be restored before going up: %w", err)
		}
		c.syncStateDir()
	} else if statErr != nil {
		return control.Result{}, fmt.Errorf("control: the down flag could not be checked before going up: %w", statErr)
	}
	// nothing runs to adopt a session until the loops below start
	c.sessions.open()
	c.downSince.Store(nil)
	c.runningMu.Lock()
	applyErr := c.applyInstalledLocked()
	c.runningMu.Unlock()
	if applyErr == nil {
		if err := os.Remove(flag); err != nil {
			applyErr = fmt.Errorf("control: the down flag could not be removed, so this node stays down: %w", err)
		} else {
			c.syncStateDir()
		}
	}
	if applyErr != nil {
		c.downSince.Store(since)
		c.runningMu.Lock()
		stopErr := c.applyInstalledLocked()
		c.runningMu.Unlock()
		c.leave()
		return control.Result{}, errors.Join(fmt.Errorf("control: could not go up: %w", applyErr), stopErr)
	}
	c.syncMesh()
	c.noteMove(false, control.CauseRequest, time.Time{}, 0)
	slog.Info("control: this node is back on the mesh")
	return control.Result{Detail: "This node is back on the mesh"}, nil
}

// applyInstalledLocked hands the reconciler and the exit what the node's place on the mesh asks of them
// a down node holds nothing in the host but the antispoof filter, the chains a kernel exit keeps while stopped, and the down set of a reconciler no disable stopped
// an up node holds what its file and the stopped set say
// the filter stays, since a down node's kernel still forwards and its services still trust mesh sources
// c.runningMu is held
func (c *Client) applyInstalledLocked() error {
	up := c.downSince.Load() == nil
	if set := c.reconcilerNow().Enable; set != nil {
		if err := set(up && c.running[control.SubsystemReconciler]); err != nil {
			return err
		}
	}
	if exit := c.exit.Load(); exit != nil {
		(*exit).SetEnabled(up)
	}
	return nil
}

// refuseWhileDown is the answer a verb that needs the mesh gets while the node is off it, and nil while it is on it
func (c *Client) refuseWhileDown(verb string) error {
	since := c.downSince.Load()
	if since == nil {
		return nil
	}
	return fmt.Errorf("control: this node is down since %s, so it cannot %s until ranet3 up puts it back on the mesh", stamp(*since), verb)
}

// noteMove records a move between up and down, for the debug view and as an event
// since is when the node went down, and closed how many sessions a down by request closed
func (c *Client) noteMove(down bool, cause string, since time.Time, closed int) {
	c.lastMove.Store(&control.UpDownChange{Down: down, Cause: cause, At: time.Now()})
	if !down {
		c.events.Emit("node.up", "", slog.String("cause", cause))
		return
	}
	attrs := []slog.Attr{slog.String("cause", cause), slog.String("since", since.Format(time.RFC3339Nano))}
	if cause == control.CauseRequest {
		attrs = append(attrs, slog.Int("closed", closed))
	}
	c.events.Emit("node.down", "", attrs...)
}

// syncStateDir makes the flag's last write or removal survive a crash, warning where the directory will not sync
// every later read already finds the flag as the verb left it, so the verb stands either way
func (c *Client) syncStateDir() {
	if err := syncDir(c.stateDir); err != nil {
		slog.Warn("the state directory did not sync, so a crash before its next write may undo the last down or up", "dir", c.stateDir, "err", err)
	}
}

// syncDir makes the last rename or removal in dir survive a crash
func syncDir(dir string) error {
	file, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

// writeDownFlag puts the flag in dir holding since, whole or not at all
func writeDownFlag(dir string, since time.Time) error {
	return statefile.WriteSynced(filepath.Join(dir, downFlag), []byte(since.Format(time.RFC3339Nano)+"\n"))
}

// readDownFlag reports whether the flag is in dir and when the node went down
// a flag holding no time still keeps the node down, since the file alone is the request, dated by its last write
func readDownFlag(dir string) (time.Time, bool, error) {
	path := filepath.Join(dir, downFlag)
	body, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	if since, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(body))); err == nil {
		return since.UTC(), true, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, false, err
	}
	slog.Warn("the down flag holds no time, so the node is down since the flag was last written", "path", path)
	return info.ModTime().UTC(), true, nil
}

// stamp writes a moment as the status and the debug views write one
func stamp(at time.Time) string { return at.UTC().Format(time.DateTime) + " UTC" }

// downStatus is the status's account of a node off the mesh, nil while it is on it
func (c *Client) downStatus() *control.Down {
	since := c.downSince.Load()
	if since == nil {
		return nil
	}
	return &control.Down{Since: *since, For: control.Duration(time.Since(*since))}
}
