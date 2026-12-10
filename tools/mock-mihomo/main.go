package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	var (
		listenAddr    string
		secret        string
		activeConns   int
		churnPerTick  int
		tickInterval  time.Duration
		uploadTick    int64
		downloadTick  int64
		closeLossUp   int64
		closeLossDown int64
	)

	flag.StringVar(&listenAddr, "listen", "0.0.0.0:9090", "HTTP/WS listen address")
	flag.StringVar(&secret, "secret", "", "optional Bearer secret required for /version and /connections")
	flag.IntVar(&activeConns, "active", 2000, "target active synthetic connections")
	flag.IntVar(&churnPerTick, "churn", 50, "connections closed and recreated per tick")
	flag.DurationVar(&tickInterval, "tick", time.Second, "snapshot push interval")
	flag.Int64Var(&uploadTick, "upload-per-tick", 1024, "upload bytes added per active connection per tick")
	flag.Int64Var(&downloadTick, "download-per-tick", 8192, "download bytes added per active connection per tick")
	flag.Int64Var(&closeLossUp, "close-loss-up", 256, "theoretical final sub-tick upload bytes lost on connection close")
	flag.Int64Var(&closeLossDown, "close-loss-down", 2048, "theoretical final sub-tick download bytes lost on connection close")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	sim := NewSimulator(SimConfig{
		Secret:          secret,
		ActiveConns:     activeConns,
		ChurnPerTick:    churnPerTick,
		TickInterval:    tickInterval,
		UploadPerTick:   uploadTick,
		DownloadPerTick: downloadTick,
		CloseLossUp:     closeLossUp,
		CloseLossDown:   closeLossDown,
		Logger:          logger,
	})
	defer sim.Close()

	srv := &http.Server{
		Addr:              sanitizeAddr(listenAddr),
		Handler:           sim.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	logger.Info("mock-mihomo listening",
		"addr", srv.Addr,
		"active_conns", activeConns,
		"churn_per_tick", churnPerTick,
		"tick", tickInterval.String(),
	)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("mock-mihomo server error", "error", err)
		os.Exit(1)
	}
}
