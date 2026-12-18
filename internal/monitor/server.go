package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"

	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/internal/logutil"
	"github.com/sandialabs/abox/internal/rpc"
	"github.com/sandialabs/abox/internal/timeout"
)

const (
	// maxLogEventSize is the maximum size of a single event to write to the log (1MB).
	// Events larger than this are rejected to prevent unbounded memory allocation.
	maxLogEventSize = 1024 * 1024
)

// Server manages the monitor daemon, reading from virtio-serial and providing RPC.
type Server struct {
	rpc.UnimplementedMonitorServer

	socketPath    string // virtio-serial socket from libvirt
	rpcSocketPath string // RPC socket for client connections
	logPath       string // path to event log file

	logWriter    *logutil.RotateWriter
	logMu        sync.Mutex // protects logWriter
	eventsLogged atomic.Uint64
	startTime    time.Time
	shutdown     chan struct{}
	grpcServer   *grpc.Server
	stopOnce     sync.Once

	connMu        sync.Mutex // protects connected/lastConnError
	connected     bool
	lastConnError string
}

// setConnected records the virtio-serial connection state; a successful
// connection clears the last connect error.
func (s *Server) setConnected(connected bool) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	s.connected = connected
	if connected {
		s.lastConnError = ""
	}
}

// recordConnectError records the most recent failed connect attempt for Status.
func (s *Server) recordConnectError(err error) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	s.lastConnError = err.Error()
}

// NewServer creates a new monitor server.
func NewServer(socketPath, rpcSocketPath, logPath string) *Server {
	return &Server{
		socketPath:    socketPath,
		rpcSocketPath: rpcSocketPath,
		logPath:       logPath,
		shutdown:      make(chan struct{}),
		startTime:     time.Now(),
	}
}

// Start starts the monitor server, reading events and providing RPC.
func (s *Server) Start(ctx context.Context) error {
	// Open log file with rotation
	writer, err := logutil.NewRotateWriter(s.logPath, logutil.DefaultRotateConfig())
	if err != nil {
		return fmt.Errorf("failed to open log file: %w", err)
	}
	s.logWriter = writer

	// UnixListenSecure verifies the peer UID (== this process) on every
	// connection, so only the same user who started the daemon can control it,
	// even if socket permissions were somehow modified.
	listener, err := rpc.UnixListenSecure(s.rpcSocketPath)
	if err != nil {
		s.closeLogWriter()
		return fmt.Errorf("failed to listen on RPC socket: %w", err)
	}

	s.grpcServer = grpc.NewServer()
	rpc.RegisterMonitorServer(s.grpcServer, s)

	// Start gRPC server in background
	go func() {
		if err := s.grpcServer.Serve(listener); err != nil {
			logging.Warn("monitor gRPC server stopped", "error", err)
		}
	}()

	logging.Debug("monitor RPC server started", "socket", s.rpcSocketPath)

	// Connect to virtio-serial and start reading events
	go s.readLoop(ctx)

	return nil
}

// readLoop continuously reads from the virtio-serial socket and logs events.
func (s *Server) readLoop(ctx context.Context) {
	// Log the first connect at INFO so a healthy service log shows the pipeline
	// came up; reconnects drop to DEBUG because a chardev that hands the client
	// an immediate EOF (e.g. guest port closed on some QEMU versions) can make
	// the connect/EOF cycle repeat every ~1s, which would otherwise flood the
	// never-rotated service log. Note "connected" means the host side of the
	// virtio-serial socket is attached — guest-side health (tetragon, the
	// abox-monitor agent) is reported by EventsLogged and the guest journals.
	// Live state is available via `monitor status`.
	everConnected := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.shutdown:
			return
		default:
		}

		// Connect to virtio-serial socket with retry. A missing socket is the
		// normal boot race (libvirt creates it at VM start, and `monitor
		// status` already reports a missing socket from its own stat), so only
		// record errors that indicate a real connect problem (e.g. EACCES) —
		// otherwise every freshly started instance would transiently show a
		// scary "no such file" as its last connect error.
		mon, err := ConnectWithRetry(ctx, s.socketPath, time.Second, func(connErr error) {
			if !errors.Is(connErr, os.ErrNotExist) {
				s.recordConnectError(connErr)
			}
		})
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			logging.Debug("failed to connect to monitor socket", "error", err)
			time.Sleep(time.Second)
			continue
		}

		s.setConnected(true)
		if everConnected {
			logging.Debug("reconnected to virtio-serial socket", "path", s.socketPath)
		} else {
			everConnected = true
			logging.Info("connected to virtio-serial socket", "path", s.socketPath)
		}

		// Read events until error or shutdown
		s.processEvents(ctx, mon)
		_ = mon.Close()
		s.setConnected(false)

		// Brief pause before reconnecting
		select {
		case <-ctx.Done():
			return
		case <-s.shutdown:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// processEvents reads events from the monitor and writes them to the log.
func (s *Server) processEvents(ctx context.Context, mon *Monitor) {
	events := mon.Events(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.shutdown:
			return
		case event, ok := <-events:
			if !ok {
				return
			}
			if err := s.logEvent(event); err != nil {
				logging.Debug("failed to log event", "error", err)
			}
		}
	}
}

// logEvent writes an event to the log file.
func (s *Server) logEvent(event *Event) error {
	// Marshal event to JSON
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("failed to marshal event: %w", err)
	}

	// Reject oversized events to prevent unbounded memory allocation
	if len(data) > maxLogEventSize {
		return fmt.Errorf("event too large: %d bytes (max %d)", len(data), maxLogEventSize)
	}

	// Write with newline (logutil.RotateWriter handles rotation and thread-safety)
	if _, err := s.logWriter.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("failed to write event: %w", err)
	}

	s.eventsLogged.Add(1)
	return nil
}

// closeLogWriter closes the log writer.
func (s *Server) closeLogWriter() {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if s.logWriter != nil {
		if err := s.logWriter.Close(); err != nil {
			logging.Warn("failed to close log writer", "error", err)
		}
		s.logWriter = nil
	}
}

// Stop stops the monitor server.
func (s *Server) Stop() {
	s.stopOnce.Do(func() {
		close(s.shutdown)
		if s.grpcServer != nil {
			s.grpcServer.GracefulStop()
		}
		s.closeLogWriter()
		if err := os.Remove(s.rpcSocketPath); err != nil && !os.IsNotExist(err) {
			logging.Warn("failed to remove RPC socket", "path", s.rpcSocketPath, "error", err)
		}
	})
}

// Done is closed once Stop has begun, including a Stop requested over RPC.
func (s *Server) Done() <-chan struct{} {
	return s.shutdown
}

// Status implements the Monitor RPC service.
func (s *Server) Status(ctx context.Context, req *rpc.Empty) (*rpc.MonitorStatus, error) {
	logging.Audit("monitor status requested", "action", logging.ActionMonitorStatus, "socket", s.rpcSocketPath)

	var logSize int64
	s.logMu.Lock()
	if s.logWriter != nil {
		logSize = s.logWriter.Size()
	}
	s.logMu.Unlock()

	uptime := time.Since(s.startTime).Round(time.Second)

	s.connMu.Lock()
	connected, lastConnError := s.connected, s.lastConnError
	s.connMu.Unlock()

	return &rpc.MonitorStatus{
		Running:          true,
		EventsLogged:     s.eventsLogged.Load(),
		LogFile:          s.logPath,
		LogSizeBytes:     logSize,
		Uptime:           uptime.String(),
		Connected:        &connected,
		LastConnectError: lastConnError,
	}, nil
}

// Shutdown implements the Monitor RPC service.
func (s *Server) Shutdown(ctx context.Context, req *rpc.Empty) (*rpc.Empty, error) {
	logging.Audit("monitor shutdown requested", "action", logging.ActionMonitorShutdown, "socket", s.rpcSocketPath)

	// Stop in background to allow RPC response to be sent
	go s.Stop()
	return &rpc.Empty{}, nil
}

// Client provides methods for connecting to the monitor daemon.
type Client struct {
	conn   *grpc.ClientConn
	client rpc.MonitorClient
}

// Dial connects to the monitor daemon RPC socket.
func Dial(socketPath string) (*Client, error) {
	conn, err := rpc.UnixDial(socketPath)
	if err != nil {
		return nil, err
	}
	return &Client{
		conn:   conn,
		client: rpc.NewMonitorClient(conn),
	}, nil
}

// Close closes the client connection.
func (c *Client) Close() error {
	return c.conn.Close()
}

// RPCClient returns the underlying RPC client.
func (c *Client) RPCClient() rpc.MonitorClient {
	return c.client
}

// ClientContext returns a context with a timeout suitable for monitor RPC calls.
func ClientContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), timeout.MonitorClient)
}
