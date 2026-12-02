// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
)

// debugCommands builds the command of every debug view
// each cmd/ranet3/debug_<view>.go appends its own from an init
var debugCommands []func(*reader) *cobra.Command

// debugCommand is the debug tree, which promises nothing beyond the revision that built it
// its --control and --json are persistent here and nowhere else, since no command under debug binds a socket
func debugCommand() *cobra.Command {
	r := &reader{}
	cmd := &cobra.Command{
		Use:   "debug",
		Short: "Debug commands",
		Long: `Most of these commands look inside a running node. They are not a
stable interface, so a command, its output and the events it reports may
change in any revision.`,
	}
	refuseUnknownCommands(cmd)
	flags := cmd.PersistentFlags()
	flags.StringVar(&r.socket, "control", control.DefaultSocket, "Path to the control socket")
	flags.BoolVar(&r.asJSON, "json", false, "Print JSON output")
	cmd.MarkPersistentFlagFilename("control", "sock")
	cmd.AddCommand(r.socketCommand(), r.buildInfoCommand())
	for _, build := range debugCommands {
		cmd.AddCommand(build(r))
	}
	return cmd
}

// socketCommand sends one request as written, for a path no command covers yet
// or a daemon of another revision
func (r *reader) socketCommand() *cobra.Command {
	timeout := control.ReadTimeout
	cmd := &cobra.Command{
		Use:   "socket [METHOD] PATH [BODY|-]",
		Short: "Send a raw control socket request",
		Long: `The method is GET, or POST when a body follows the path, and a body of -
is read from standard input to its end before the request is sent. The
timeout bounds the exchange with the daemon and not that read. The answer
prints as it arrives and its status line goes to standard error. A finite
answer cut short by the timeout fails. The command exits 1 when the status
is not 2xx.`,
		Args:              cobra.RangeArgs(1, 3),
		ValidArgsFunction: completeRaw,
		RunE: func(cmd *cobra.Command, args []string) error {
			method, path, body, err := rawRequest(args, cmd.InOrStdin())
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			response, err := control.Dial(r.socket).Raw(ctx, method, path, body)
			if err != nil {
				return err
			}
			defer response.Body.Close()
			fmt.Fprintln(cmd.ErrOrStderr(), response.Proto, response.Status)
			// only trace and followed events are known to keep a successful answer open
			stream := method == http.MethodGet && response.Request.URL.Path == control.PathDebugTrace
			if method == http.MethodGet && response.Request.URL.Path == control.PathDebugEvents {
				stream, _ = strconv.ParseBool(response.Request.URL.Query().Get("follow"))
			}
			if _, err := io.Copy(cmd.OutOrStdout(), response.Body); err != nil &&
				(response.ContentLength >= 0 || !stream || !errors.Is(err, context.DeadlineExceeded)) {
				return err
			}
			if response.StatusCode/100 != 2 {
				return exitCode(1)
			}
			return nil
		},
	}
	cmd.Flags().Var((*durationValue)(&timeout), "timeout", "Request timeout")
	cmd.RegisterFlagCompletionFunc("timeout", cobra.NoFileCompletions)
	return cmd
}

// completeRaw offers a method or a path for the first word and a path after a method
// a body is free text, so nothing is offered for it
func completeRaw(_ *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
	paths := append([]string{
		control.PathStatus, control.PathNeighbors, control.PathRoutes, control.PathSessions, control.PathPeers, control.PathMetrics,
		control.PathDisable, control.PathEnable, control.PathRedial, control.PathRekey, control.PathReload, control.PathDown, control.PathUp,
	}, slices.Sorted(control.DebugPaths())...)
	var offered []string
	switch {
	case len(args) == 0:
		offered = append([]string{http.MethodGet, http.MethodHead, http.MethodPost}, paths...)
	case len(args) == 1 && !strings.HasPrefix(args[0], "/"):
		offered = paths
	}
	var out []cobra.Completion
	for _, word := range offered {
		if strings.HasPrefix(word, toComplete) {
			out = append(out, word)
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

// rawRequest reads METHOD PATH BODY
// the method is GET where it is left out, or POST where a body follows the path
func rawRequest(args []string, stdin io.Reader) (method, path string, body io.Reader, err error) {
	if !strings.HasPrefix(args[0], "/") {
		method, args = strings.ToUpper(args[0]), args[1:]
	}
	if len(args) == 0 || !strings.HasPrefix(args[0], "/") {
		return "", "", nil, errors.New("debug socket takes a path starting with a slash, such as /v0/status")
	}
	path = args[0]
	switch {
	case len(args) > 2:
		return "", "", nil, errors.New("debug socket takes a method, a path and a body, and nothing after them")
	case len(args) == 2:
		data := []byte(args[1])
		// read whole before the dial, since the daemon's request timeout does not wait on standard input
		if args[1] == "-" {
			if data, err = io.ReadAll(io.LimitReader(stdin, control.MaxRequest+1)); err != nil {
				return "", "", nil, fmt.Errorf("debug socket: reading the body from standard input: %w", err)
			}
		}
		if len(data) > control.MaxRequest {
			return "", "", nil, fmt.Errorf("debug socket takes a body of at most %d bytes, the most the daemon takes", control.MaxRequest)
		}
		body = bytes.NewReader(data)
	}
	switch {
	case method != "":
	case body != nil:
		method = http.MethodPost
	default:
		method = http.MethodGet
	}
	return method, path, body, nil
}

// buildInfoCommand prints what the toolchain recorded about this binary
// the daemon's own build is under debug runtime
func (r *reader) buildInfoCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "buildinfo",
		Short: "Print Go build information",
		Long: `The information is the one this binary carries. The build of the running
node is under debug runtime.`,
		Args:              noArguments,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			info, ok := debug.ReadBuildInfo()
			if !ok {
				return errors.New("this binary carries no build information")
			}
			w := cmd.OutOrStdout()
			return emit(w, r.asJSON, info, func() { io.WriteString(w, info.String()) })
		},
	}
}
