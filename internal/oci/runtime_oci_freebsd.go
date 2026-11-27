package oci

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	rspec "github.com/opencontainers/runtime-spec/specs-go"
	"go.podman.io/storage/pkg/reexec"

	"github.com/cri-o/cri-o/internal/config/jail"
	"github.com/cri-o/cri-o/internal/log"
)

//nolint:gochecknoinits // Init function is intentional here.
func init() {
	reexec.Register("crio-pf-ctr", portForwardContainerChild)
}

func portForwardContainerChild() {
	jailName := os.Args[1]
	port, err := strconv.Atoi(os.Args[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "malformed port %s: %v", port, err)
		os.Exit(1)
	}

	j, err := jail.FindByName(jailName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "jail find %s: %v", jailName, err)
		os.Exit(1)
	}
	err = j.Attach()
	if err != nil {
		fmt.Fprintf(os.Stderr, "jail attach %s: %v", jailName, err)
		os.Exit(1)
	}

	// localhost can resolve to both IPv4 and IPv6 addresses in dual-stack systems
	// but the application can be listening in one of the IP families only.
	// golang has enabled RFC 6555 Fast Fallback (aka HappyEyeballs) by default in 1.12
	// It means that if a host resolves to both IPv6 and IPv4, it will try to connect to any
	// of those addresses and use the working connection.
	// xref https://github.com/golang/go/commit/efc185029bf770894defe63cec2c72a4c84b2ee9
	// However, the implementation uses go routines to start both connections in parallel,
	// and this has limitations when running inside a namespace, so we try to the connections
	// serially disabling the Fast Fallback support.
	// xref https://github.com/golang/go/issues/44922
	d := net.Dialer{FallbackDelay: -1}

	// We use an empty hostname instead of localhost here since this
	// implementation attaches to the infra container jail to perform the
	// port forwarding. The infra container does not have an /etc/hosts
	// file. Passing an empty hostname is equivalent to localhost without
	// the dependency on /etc/hosts.
	//
	// TODO possibly propagate context cancellation from the parent process?
	conn, err := d.Dial("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to connect to localhost:%d inside namespace %s: %w", port, jailName, err)
		os.Exit(1)
	}
	defer conn.Close()

	errCh := make(chan error, 2)

	debug := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, fmt.Sprintf(
			"PortForward (id: %s, port: %d): %s", jailName, port, format,
		), args...)
	}

	// Copy from the namespace port connection to the client stream
	go func() {
		debug("copy data from container to client")

		_, err := io.Copy(os.Stdout, conn)
		errCh <- err
	}()

	// Copy from the client stream to the namespace port connection
	go func() {
		debug("copy data from client to container")

		_, err := io.Copy(conn, os.Stdin)
		errCh <- err
	}()

	// Wait until the first error is returned by one of the connections.
	errFwd := <-errCh
	debug("stop forwarding in direction: %v", errFwd)

	// give a chance to terminate gracefully or timeout
	const timeout = time.Second
	select {
	case e := <-errCh:
		if errFwd == nil {
			errFwd = e
		}
		debug("stopped forwarding in both directions")

	case <-time.After(timeout):
		debug("timed out waiting to close the connection")
	}

	if errFwd != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// PortForwardContainer forwards the specified port into the provided container.
func (r *runtimeOCI) PortForwardContainer(ctx context.Context, c *Container, netNsPath string, port int32, stream io.ReadWriteCloser) error {
	cmd := reexec.CommandContext(ctx, "crio-pf-ctr", netNsPath, strconv.FormatInt(int64(port), 10))

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("error getting stdout pipe for port forward process: %w", err)
	}

	defer stdout.Close()

	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("error getting stderr pipe for port forward process: %w", err)
	}
	defer stderr.Close()

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("error getting stdin pipe for port forward process: %w", err)
	}
	defer stdin.Close()

	if err := cmd.Start(); err != nil {
		return err
	}

	errCh := make(chan error, 2)

	debug := func(format string, args ...any) {
		log.Debugf(ctx, fmt.Sprintf(
			"PortForward (id: %s, port: %d): %s", c.ID(), port, format,
		), args...)
	}

	// Copy from the namespace port connection to the client stream
	go func() {
		debug("copy data from container to client")

		_, err := io.Copy(stream, stdout)
		errCh <- err
	}()

	// Copy from the client stream to the namespace port connection
	go func() {
		debug("copy data from client to container")

		_, err := io.Copy(stdin, stream)
		errCh <- err
	}()

	// Wait until the first error is returned by one of the connections we
	// use errFwd to store the result of the port forwarding operation if
	// the context is cancelled close everything and return
	var errFwd error
	select {
	case errFwd = <-errCh:
		debug("stop forwarding in direction: %v", errFwd)
	case <-ctx.Done():
		debug("cancelled: %v", ctx.Err())
		errFwd = ctx.Err()
	}

	// give a chance to terminate gracefully or timeout
	const timeout = time.Second
	select {
	case e := <-errCh:
		if errFwd == nil {
			errFwd = e
		}

		debug("stopped forwarding in both directions")

	case <-time.After(timeout):
		debug("timed out waiting to close the connection")

	case <-ctx.Done():
		debug("cancelled: %v", ctx.Err())
		errFwd = ctx.Err()
	}

	errOutput, errReadAll := io.ReadAll(stderr)
	if err := cmd.Wait(); err != nil {
		if errReadAll == nil && len(errOutput) > 0 {
			return fmt.Errorf("error while port forwarding: %s", string(errOutput))
		}
		return err
	}
	return errFwd
}

func setPipeOwner(fd int, u rspec.User) error {
	return nil
}
